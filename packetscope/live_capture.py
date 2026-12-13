import os
import re
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import BinaryIO, TextIO
from uuid import uuid4

from .live_alerts import (
    LiveAlertProcessor,
    LiveAlertSnapshot,
    TSHARK_OUTPUT_FIELDS,
    parse_tshark_record,
)


MAX_CAPTURE_STORAGE_BYTES = 10_000_000_000
CAPTURE_ROTATION_FILE_BYTES = 64 * 1024 * 1024
CAPTURE_FILE_SIZE_MARGIN_BYTES = 64 * 1024
MAX_CAPTURE_FILES = MAX_CAPTURE_STORAGE_BYTES // CAPTURE_ROTATION_FILE_BYTES
CAPTURE_SNAPLEN_BYTES = 256
DEFAULT_CAPTURE_DIRECTORY = Path(__file__).resolve().parents[1] / "PCAP"
_INTERFACE_LINE = re.compile(r"^\s*\d+\.\s+(\S+)(?:\s+\((.*)\))?\s*$")


class LiveCaptureError(RuntimeError):
    """Local packet capture could not be started or completed."""


@dataclass(frozen=True, slots=True)
class CaptureInterface:
    name: str
    description: str


@dataclass(frozen=True, slots=True)
class CaptureFileInfo:
    path: Path
    size_bytes: int
    modified_at: datetime


class LiveCaptureSession:
    def __init__(
        self,
        interface: CaptureInterface,
        port: int | None,
        capture_directory: Path,
        capture_base_path: Path,
        process: subprocess.Popen[str],
        stderr_file: BinaryIO,
        alert_processor: LiveAlertProcessor | None = None,
    ) -> None:
        self.interface = interface
        self.port = port
        self.capture_directory = capture_directory
        self.capture_base_path = capture_base_path
        self._process = process
        self._stderr_file = stderr_file
        self._alert_processor = alert_processor
        self.started_at = time.monotonic()
        self._cleaned_up = False
        self._maintenance_error: LiveCaptureError | None = None
        self._stream_error: LiveCaptureError | None = None
        self._output_thread = threading.Thread(
            target=self._consume_capture_output,
            name="packetscope-capture-output",
            daemon=True,
        )
        self._output_thread.start()

    @property
    def is_running(self) -> bool:
        return self._process.poll() is None

    @property
    def seconds_elapsed(self) -> int:
        return max(0, int(time.monotonic() - self.started_at))

    @property
    def alert_snapshot(self) -> LiveAlertSnapshot | None:
        if self._alert_processor is None:
            return None
        return self._alert_processor.snapshot()

    def stop(self) -> tuple[Path, ...]:
        if self._process.poll() is None:
            try:
                self._process.send_signal(signal.SIGINT)
            except ProcessLookupError:
                pass

        try:
            return_code = self._process.wait(timeout=10)
        except subprocess.TimeoutExpired as error:
            self._process.kill()
            self._process.wait()
            raise LiveCaptureError(
                "TShark did not stop cleanly within 10 seconds"
            ) from error

        self._output_thread.join(timeout=10)
        if self._output_thread.is_alive():
            raise LiveCaptureError("TShark output processing did not stop")

        self._stderr_file.seek(0)
        error_output = self._stderr_file.read().decode("utf-8", errors="replace").strip()
        if self._stream_error is not None:
            raise self._stream_error
        if return_code != 0:
            detail = f": {error_output}" if error_output else ""
            raise LiveCaptureError(
                f"Wireshark TShark exited with status {return_code}{detail}"
            )
        if self._maintenance_error is not None:
            raise self._maintenance_error

        capture_paths = tuple(
            sorted(
                (
                    path
                    for path in self.capture_directory.glob(
                        f"{self.capture_base_path.stem}*.pcap"
                    )
                    if path.is_file() and path.stat().st_size > 0
                ),
                key=lambda path: (path.stat().st_mtime_ns, path.name),
            )
        )
        if not capture_paths:
            raise LiveCaptureError("TShark did not produce any PCAP files")
        return capture_paths

    def cleanup(self) -> None:
        if self._cleaned_up:
            return
        if self._process.poll() is None:
            try:
                self._process.send_signal(signal.SIGINT)
            except ProcessLookupError:
                pass
            try:
                self._process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait()
        self._output_thread.join(timeout=5)
        if self._process.stdout is not None:
            self._process.stdout.close()
        self._stderr_file.close()
        self._cleaned_up = True

    def _consume_capture_output(self) -> None:
        output: TextIO | None = self._process.stdout
        if output is None:
            self._maintenance_error = LiveCaptureError(
                "TShark did not provide a packet output stream"
            )
            return
        next_storage_check = 0.0
        for line in output:
            if not line.strip():
                continue
            if (
                self._alert_processor is not None
                and self._stream_error is None
                and self._alert_processor.is_active
            ):
                try:
                    record = parse_tshark_record(line)
                    if record is not None:
                        self._alert_processor.observe(record)
                except (ValueError, OSError) as error:
                    self._stream_error = LiveCaptureError(
                        f"could not process live packet output: {error}"
                    )
                    self._stop_after_output_error()
            now = time.monotonic()
            if now >= next_storage_check and self._maintenance_error is None:
                try:
                    prune_capture_directory(
                        self.capture_directory,
                        protect_newest=True,
                    )
                except (LiveCaptureError, OSError) as error:
                    self._maintenance_error = LiveCaptureError(
                        f"could not maintain the PCAP archive: {error}"
                    )
                    self._stop_after_output_error()
                next_storage_check = now + 1

    def _stop_after_output_error(self) -> None:
        try:
            self._process.send_signal(signal.SIGINT)
        except ProcessLookupError:
            pass


def resolve_dumpcap_executable() -> Path:
    configured_path = os.environ.get("PACKETSCOPE_DUMPCAP")
    if configured_path:
        return Path(configured_path).expanduser()
    return Path("dumpcap")


def resolve_tshark_executable() -> Path:
    configured_path = os.environ.get("PACKETSCOPE_TSHARK")
    if configured_path:
        return Path(configured_path).expanduser()
    return Path("tshark")


def list_capture_interfaces(
    executable: str | os.PathLike[str] | None = None,
) -> tuple[CaptureInterface, ...]:
    dumpcap = Path(executable) if executable is not None else resolve_dumpcap_executable()
    try:
        result = subprocess.run(
            [str(dumpcap), "-D"],
            check=False,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
    except FileNotFoundError as error:
        raise LiveCaptureError(
            "Wireshark dumpcap was not found; install Wireshark's capture tools first"
        ) from error
    except PermissionError as error:
        raise LiveCaptureError(
            "permission denied while running Wireshark dumpcap; TShark uses the "
            "same capture component, so configure authorized capture access for "
            "this account"
        ) from error
    except OSError as error:
        raise LiveCaptureError(
            f"could not run Wireshark dumpcap ({dumpcap}): {error}"
        ) from error
    except subprocess.TimeoutExpired as error:
        raise LiveCaptureError("Wireshark dumpcap interface listing timed out") from error

    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        message = f": {detail}" if detail else ""
        raise LiveCaptureError(
            f"Wireshark dumpcap could not list capture interfaces{message}"
        )

    interfaces = parse_capture_interfaces(result.stdout)
    if not interfaces:
        raise LiveCaptureError("Wireshark dumpcap reported no usable local interfaces")
    return interfaces


def parse_capture_interfaces(output: str) -> tuple[CaptureInterface, ...]:
    interfaces: list[CaptureInterface] = []
    for line in output.splitlines():
        match = _INTERFACE_LINE.fullmatch(line)
        if match is None:
            continue
        name, description = match.groups()
        normalized_name = name.casefold()
        normalized_description = (description or "").casefold()
        if (
            normalized_name in {"any", "-"}
            or normalized_name.startswith(("rpcap://", "tcp@"))
            or "monitor" in normalized_name
            or "monitor" in normalized_description
            or normalized_name.startswith("mon")
            or normalized_name.endswith("mon")
        ):
            continue
        interfaces.append(
            CaptureInterface(name=name, description=description or name)
        )
    return tuple(interfaces)


def capture_storage_usage(
    capture_directory: Path = DEFAULT_CAPTURE_DIRECTORY,
) -> tuple[int, int]:
    try:
        files = _capture_files(capture_directory)
        return sum(path.stat().st_size for path in files), len(files)
    except OSError as error:
        raise LiveCaptureError(
            f"could not inspect the PCAP archive {capture_directory}: {error}"
        ) from error


def list_capture_files(
    capture_directory: Path = DEFAULT_CAPTURE_DIRECTORY,
) -> tuple[CaptureFileInfo, ...]:
    try:
        captures = []
        for path in _capture_files(capture_directory):
            stat = path.stat()
            captures.append(
                CaptureFileInfo(
                    path=path,
                    size_bytes=stat.st_size,
                    modified_at=datetime.fromtimestamp(stat.st_mtime).astimezone(),
                )
            )
    except OSError as error:
        raise LiveCaptureError(
            f"could not list the PCAP archive {capture_directory}: {error}"
        ) from error
    return tuple(
        sorted(
            captures,
            key=lambda capture: (capture.modified_at, capture.path.name),
            reverse=True,
        )
    )


def prune_capture_directory(
    capture_directory: Path = DEFAULT_CAPTURE_DIRECTORY,
    *,
    protect_newest: bool = False,
) -> None:
    reserve_bytes = CAPTURE_ROTATION_FILE_BYTES + CAPTURE_FILE_SIZE_MARGIN_BYTES
    target_bytes = MAX_CAPTURE_STORAGE_BYTES - reserve_bytes
    files = _capture_files(capture_directory)
    file_stats = [(path, path.stat()) for path in files]
    total_bytes = sum(stat.st_size for _, stat in file_stats)
    newest_path = (
        max(file_stats, key=lambda item: (item[1].st_mtime_ns, item[0].name))[0]
        if protect_newest and file_stats
        else None
    )

    for path, stat in sorted(
        file_stats, key=lambda item: (item[1].st_mtime_ns, item[0].name)
    ):
        if total_bytes <= target_bytes:
            break
        if path == newest_path:
            continue
        try:
            path.unlink()
        except OSError as error:
            raise LiveCaptureError(
                f"could not remove the oldest PCAP file {path}: {error}"
            ) from error
        total_bytes -= stat.st_size

    if total_bytes > target_bytes:
        raise LiveCaptureError(
            "the PCAP archive cannot free enough space while a capture file is open"
        )


def start_live_capture(
    interface_name: str,
    port: int | None,
    *,
    executable: str | os.PathLike[str] | None = None,
    tshark_executable: str | os.PathLike[str] | None = None,
    capture_directory: Path = DEFAULT_CAPTURE_DIRECTORY,
    alert_processor: LiveAlertProcessor | None = None,
) -> LiveCaptureSession:
    if port is not None and (type(port) is not int or not 0 <= port <= 65_535):
        raise LiveCaptureError("port must be All or an integer from 0 to 65535")

    dumpcap = Path(executable) if executable is not None else resolve_dumpcap_executable()
    interfaces = list_capture_interfaces(dumpcap)
    selected_interface = next(
        (interface for interface in interfaces if interface.name == interface_name),
        None,
    )
    if selected_interface is None:
        raise LiveCaptureError("select one of the listed local interfaces")
    tshark = (
        Path(tshark_executable)
        if tshark_executable is not None
        else resolve_tshark_executable()
    )

    try:
        capture_directory.mkdir(parents=True, exist_ok=True)
        prune_capture_directory(capture_directory)
        current_bytes, _ = capture_storage_usage(capture_directory)
    except OSError as error:
        raise LiveCaptureError(
            f"could not prepare the PCAP archive {capture_directory}: {error}"
        ) from error

    available_files = (
        MAX_CAPTURE_STORAGE_BYTES
        - current_bytes
        - CAPTURE_FILE_SIZE_MARGIN_BYTES
    ) // CAPTURE_ROTATION_FILE_BYTES
    file_count = min(MAX_CAPTURE_FILES, max(1, available_files))
    capture_base_path = (
        capture_directory / f"packetscope-{uuid4().hex}.pcap"
    )
    stderr_file = tempfile.TemporaryFile(mode="w+b")
    command = _build_capture_command(
        tshark,
        selected_interface,
        port,
        capture_base_path,
        file_count,
    )
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=stderr_file,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as error:
        stderr_file.close()
        raise LiveCaptureError(
            f"could not start Wireshark TShark: {error}"
        ) from error

    return LiveCaptureSession(
        interface=selected_interface,
        port=port,
        capture_directory=capture_directory,
        capture_base_path=capture_base_path,
        process=process,
        stderr_file=stderr_file,
        alert_processor=alert_processor,
    )


def _capture_files(capture_directory: Path) -> tuple[Path, ...]:
    if not capture_directory.exists():
        return ()
    try:
        return tuple(
            path
            for path in capture_directory.glob("*.pcap")
            if path.is_file() and not path.is_symlink()
        )
    except OSError as error:
        raise LiveCaptureError(
            f"could not read the PCAP archive {capture_directory}: {error}"
        ) from error


def _build_capture_command(
    executable: Path,
    interface: CaptureInterface,
    port: int | None,
    capture_path: Path,
    file_count: int,
) -> list[str]:
    command = [
        str(executable),
        "-n",
        "-l",
        "-o",
        "tcp.desegment_tcp_streams:TRUE",
        "-o",
        "tcp.reassemble_out_of_order:TRUE",
        "-i",
        interface.name,
        "-p",
        "-s",
        str(CAPTURE_SNAPLEN_BYTES),
        "-F",
        "pcap",
        "-b",
        f"filesize:{CAPTURE_ROTATION_FILE_BYTES // 1024}",
        "-b",
        f"files:{file_count}",
        "-w",
        str(capture_path),
        "-P",
        "-T",
        "fields",
    ]
    for field in TSHARK_OUTPUT_FIELDS:
        command.extend(["-e", field])
    command.extend(
        [
            "-E",
            "separator=/t",
            "-E",
            "header=n",
            "-E",
            "quote=n",
            "-E",
            "occurrence=f",
        ]
    )
    if port is not None:
        command.extend(["-f", f"port {port}"])
    return command
