import os
import re
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO


MAX_CAPTURE_DURATION_SECONDS = 300
MAX_CAPTURE_FILE_BYTES = 100 * 1024 * 1024
CAPTURE_SNAPLEN_BYTES = 256
_INTERFACE_LINE = re.compile(r"^\s*\d+\.\s+(\S+)(?:\s+\((.*)\))?\s*$")


class LiveCaptureError(RuntimeError):
    """Local packet capture could not be started or completed."""


@dataclass(frozen=True, slots=True)
class CaptureInterface:
    name: str
    description: str


class LiveCaptureSession:
    def __init__(
        self,
        interface: CaptureInterface,
        port: int | None,
        duration_seconds: int,
        temporary_directory: tempfile.TemporaryDirectory[str],
        capture_path: Path,
        process: subprocess.Popen[bytes],
        stderr_file: BinaryIO,
    ) -> None:
        self.interface = interface
        self.port = port
        self.duration_seconds = duration_seconds
        self.capture_path = capture_path
        self._temporary_directory = temporary_directory
        self._process = process
        self._stderr_file = stderr_file
        self.started_at = time.monotonic()
        self._cleaned_up = False

    @property
    def is_running(self) -> bool:
        return self._process.poll() is None

    @property
    def seconds_remaining(self) -> int:
        elapsed = time.monotonic() - self.started_at
        return max(0, self.duration_seconds - int(elapsed))

    def stop(self) -> Path:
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
                "dumpcap did not stop cleanly within 10 seconds"
            ) from error

        self._stderr_file.seek(0)
        error_output = self._stderr_file.read().decode("utf-8", errors="replace").strip()
        if return_code != 0:
            detail = f": {error_output}" if error_output else ""
            raise LiveCaptureError(
                f"dumpcap exited with status {return_code}{detail}"
            )
        if not self.capture_path.is_file() or self.capture_path.stat().st_size == 0:
            raise LiveCaptureError("dumpcap did not produce a capture file")
        return self.capture_path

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
        self._stderr_file.close()
        self._temporary_directory.cleanup()
        self._cleaned_up = True


def resolve_dumpcap_executable() -> Path:
    configured_path = os.environ.get("PACKETSCOPE_DUMPCAP")
    if configured_path:
        return Path(configured_path).expanduser()
    return Path("dumpcap")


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
            "dumpcap was not found; install Wireshark's capture tools first"
        ) from error
    except PermissionError as error:
        raise LiveCaptureError(
            "permission denied while running dumpcap; configure authorized "
            "capture access for this account"
        ) from error
    except OSError as error:
        raise LiveCaptureError(
            f"could not run dumpcap ({dumpcap}): {error}"
        ) from error
    except subprocess.TimeoutExpired as error:
        raise LiveCaptureError("dumpcap interface listing timed out") from error

    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        message = f": {detail}" if detail else ""
        raise LiveCaptureError(
            f"dumpcap could not list capture interfaces{message}"
        )

    interfaces = parse_capture_interfaces(result.stdout)
    if not interfaces:
        raise LiveCaptureError("dumpcap reported no usable local interfaces")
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


def start_live_capture(
    interface_name: str,
    port: int | None,
    duration_seconds: int,
    *,
    executable: str | os.PathLike[str] | None = None,
) -> LiveCaptureSession:
    if port is not None and (type(port) is not int or not 0 <= port <= 65_535):
        raise LiveCaptureError("port must be All or an integer from 0 to 65535")
    if (
        type(duration_seconds) is not int
        or not 1 <= duration_seconds <= MAX_CAPTURE_DURATION_SECONDS
    ):
        raise LiveCaptureError(
            f"duration must be between 1 and {MAX_CAPTURE_DURATION_SECONDS} seconds"
        )

    dumpcap = Path(executable) if executable is not None else resolve_dumpcap_executable()
    interfaces = list_capture_interfaces(dumpcap)
    selected_interface = next(
        (interface for interface in interfaces if interface.name == interface_name),
        None,
    )
    if selected_interface is None:
        raise LiveCaptureError("select one of the listed local interfaces")

    temporary_directory = tempfile.TemporaryDirectory(prefix="packetscope-live-")
    capture_path = Path(temporary_directory.name) / "live-capture.pcapng"
    stderr_file = tempfile.TemporaryFile(mode="w+b")
    command = _build_capture_command(
        dumpcap, selected_interface, port, duration_seconds, capture_path
    )
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=stderr_file,
        )
    except OSError as error:
        stderr_file.close()
        temporary_directory.cleanup()
        raise LiveCaptureError(f"could not start dumpcap: {error}") from error

    return LiveCaptureSession(
        interface=selected_interface,
        port=port,
        duration_seconds=duration_seconds,
        temporary_directory=temporary_directory,
        capture_path=capture_path,
        process=process,
        stderr_file=stderr_file,
    )


def _build_capture_command(
    executable: Path,
    interface: CaptureInterface,
    port: int | None,
    duration_seconds: int,
    capture_path: Path,
) -> list[str]:
    command = [
        str(executable),
        "-q",
        "-i",
        interface.name,
        "-p",
        "-s",
        str(CAPTURE_SNAPLEN_BYTES),
        "-a",
        f"duration:{duration_seconds}",
        "-a",
        f"filesize:{MAX_CAPTURE_FILE_BYTES // 1024}",
        "-w",
        str(capture_path),
    ]
    if port is not None:
        command.extend(["-f", f"port {port}"])
    return command
