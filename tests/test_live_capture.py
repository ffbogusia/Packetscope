import json
import os
import time
from pathlib import Path
from unittest.mock import Mock

import pytest

from packetscope.detections import DetectionAlert, DetectionConfig
from packetscope.live_alerts import LiveAlertProcessor
import packetscope.live_capture as live_capture_module
from packetscope.live_capture import (
    CAPTURE_ROTATION_FILE_BYTES,
    CAPTURE_SNAPLEN_BYTES,
    CaptureInterface,
    LiveCaptureError,
    list_capture_interfaces,
    list_capture_files,
    prune_capture_directory,
    start_live_capture,
)


def test_interface_listing_excludes_aggregate_any_interface(
    tmp_path: Path,
) -> None:
    executable = _write_fake_dumpcap(tmp_path)

    interfaces = list_capture_interfaces(executable)

    assert interfaces == (
        CaptureInterface("lo", "Loopback interface"),
        CaptureInterface("eth0", "Ethernet"),
    )


def test_interface_listing_reports_permission_denial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "packetscope.live_capture.subprocess.run",
        Mock(side_effect=PermissionError("permission denied")),
    )

    with pytest.raises(LiveCaptureError, match="permission denied"):
        list_capture_interfaces("dumpcap")


def test_interface_listing_reports_missing_dumpcap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "packetscope.live_capture.subprocess.run",
        Mock(side_effect=FileNotFoundError("not found")),
    )

    with pytest.raises(LiveCaptureError, match="dumpcap was not found"):
        list_capture_interfaces("dumpcap")


@pytest.mark.parametrize(
    ("port", "expected_filter"),
    [
        (None, None),
        (53, ["-f", "port 53"]),
    ],
)
def test_capture_uses_one_non_promiscuous_interface_and_resource_limits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    port: int | None,
    expected_filter: list[str] | None,
) -> None:
    executable = _write_fake_dumpcap(tmp_path)
    tshark = _write_fake_tshark(tmp_path)
    args_file = tmp_path / "capture-args.json"
    monkeypatch.setenv("PACKETSCOPE_FAKE_CAPTURE_ARGS", str(args_file))

    session = start_live_capture(
        "eth0",
        port,
        executable=executable,
        tshark_executable=tshark,
        capture_directory=tmp_path / "PCAP",
    )
    try:
        for _ in range(200):
            if args_file.is_file():
                break
            time.sleep(0.01)
        else:
            pytest.fail("fake dumpcap did not start")
        capture_paths = session.stop()
        args = json.loads(args_file.read_text(encoding="utf-8"))
    finally:
        session.cleanup()

    assert args[args.index("-i") + 1] == "eth0"
    assert "-p" in args
    assert args[args.index("-s") + 1] == str(CAPTURE_SNAPLEN_BYTES)
    assert "-a" not in args
    assert args[args.index("-F") + 1] == "pcap"
    assert args[args.index("-o") + 1] == "tcp.desegment_tcp_streams:TRUE"
    assert args[args.index("-o", args.index("-o") + 1) + 1] == (
        "tcp.reassemble_out_of_order:TRUE"
    )
    assert "-P" in args
    assert args[args.index("-T") + 1] == "fields"
    assert args[args.index("-e") + 1] == "frame.time_epoch"
    assert "tcp.payload" in args
    assert "http.request.uri" in args
    ring_options = [
        args[index + 1] for index, value in enumerate(args[:-1]) if value == "-b"
    ]
    assert f"filesize:{CAPTURE_ROTATION_FILE_BYTES // 1024}" in ring_options
    assert f"files:{live_capture_module.MAX_CAPTURE_FILES}" in ring_options
    assert len(capture_paths) == 1
    assert capture_paths[0].parent == tmp_path / "PCAP"
    assert capture_paths[0].suffix == ".pcap"
    assert capture_paths[0].read_bytes() == b"synthetic capture"
    assert capture_paths[0].exists()
    if expected_filter is None:
        assert "-f" not in args
    else:
        assert args[args.index("-f") : args.index("-f") + 2] == expected_filter


def test_capture_archive_prunes_oldest_pcap_to_reserve_rotation_space(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    capture_directory = tmp_path / "PCAP"
    capture_directory.mkdir()
    oldest = capture_directory / "oldest.pcap"
    middle = capture_directory / "middle.pcap"
    newest = capture_directory / "newest.pcap"
    for path in (oldest, middle, newest):
        path.write_bytes(b"1234")
    os.utime(oldest, (1, 1))
    os.utime(middle, (2, 2))
    os.utime(newest, (3, 3))
    monkeypatch.setattr(live_capture_module, "MAX_CAPTURE_STORAGE_BYTES", 12)
    monkeypatch.setattr(live_capture_module, "CAPTURE_ROTATION_FILE_BYTES", 4)
    monkeypatch.setattr(live_capture_module, "CAPTURE_FILE_SIZE_MARGIN_BYTES", 0)

    prune_capture_directory(capture_directory)

    assert not oldest.exists()
    assert middle.exists()
    assert newest.exists()


def test_capture_archive_lists_files_newest_first_with_sizes(
    tmp_path: Path,
) -> None:
    capture_directory = tmp_path / "PCAP"
    capture_directory.mkdir()
    older = capture_directory / "older.pcap"
    newer = capture_directory / "newer.pcap"
    older.write_bytes(b"old")
    newer.write_bytes(b"newer")
    os.utime(older, (1, 1))
    os.utime(newer, (2, 2))

    captures = list_capture_files(capture_directory)

    assert tuple(capture.path.name for capture in captures) == (
        "newer.pcap",
        "older.pcap",
    )
    assert tuple(capture.size_bytes for capture in captures) == (5, 3)


def test_capture_ring_buffer_size_accounts_for_existing_archive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    executable = _write_fake_dumpcap(tmp_path)
    tshark = _write_fake_tshark(tmp_path)
    args_file = tmp_path / "capture-args.json"
    capture_directory = tmp_path / "PCAP"
    capture_directory.mkdir()
    (capture_directory / "previous.pcap").write_bytes(b"x" * 116)
    monkeypatch.setenv("PACKETSCOPE_FAKE_CAPTURE_ARGS", str(args_file))
    monkeypatch.setattr(live_capture_module, "MAX_CAPTURE_STORAGE_BYTES", 120)
    monkeypatch.setattr(live_capture_module, "CAPTURE_ROTATION_FILE_BYTES", 4)
    monkeypatch.setattr(live_capture_module, "CAPTURE_FILE_SIZE_MARGIN_BYTES", 0)
    monkeypatch.setattr(live_capture_module, "MAX_CAPTURE_FILES", 30)

    session = start_live_capture(
        "eth0",
        None,
        executable=executable,
        tshark_executable=tshark,
        capture_directory=capture_directory,
    )
    try:
        for _ in range(200):
            if args_file.is_file():
                break
            time.sleep(0.01)
        else:
            pytest.fail("fake dumpcap did not start")
        args = json.loads(args_file.read_text(encoding="utf-8"))
    finally:
        session.cleanup()

    ring_options = [
        args[index + 1] for index, value in enumerate(args[:-1]) if value == "-b"
    ]
    assert "files:1" in ring_options


def test_capture_stream_emits_live_alerts_before_stop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dumpcap = _write_fake_dumpcap(tmp_path)
    tshark = _write_fake_tshark(tmp_path)
    monkeypatch.setenv(
        "PACKETSCOPE_FAKE_CAPTURE_LINE",
        _tshark_syn_line(1, 22),
    )
    processor = LiveAlertProcessor(
        config=DetectionConfig(
            port_scan_min_distinct_ports=1,
            connection_rate_min_records=100,
        ),
        max_records=10,
    )

    session = start_live_capture(
        "eth0",
        None,
        executable=dumpcap,
        tshark_executable=tshark,
        capture_directory=tmp_path / "PCAP",
        alert_processor=processor,
    )
    try:
        for _ in range(200):
            snapshot = session.alert_snapshot
            if snapshot is not None and snapshot.total_alert_count:
                break
            time.sleep(0.01)
        else:
            pytest.fail(
                f"live alert was not emitted: {snapshot}; "
                f"stream error: {session._stream_error}"
            )

        assert snapshot is not None
        assert snapshot.processed_records == 1
        assert isinstance(snapshot.alerts[0], DetectionAlert)
    finally:
        session.cleanup()


def test_capture_surfaces_malformed_tshark_packet_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dumpcap = _write_fake_dumpcap(tmp_path)
    tshark = _write_fake_tshark(tmp_path)
    monkeypatch.setenv("PACKETSCOPE_FAKE_CAPTURE_LINE", "malformed")
    processor = LiveAlertProcessor(max_records=10)

    session = start_live_capture(
        "eth0",
        None,
        executable=dumpcap,
        tshark_executable=tshark,
        capture_directory=tmp_path / "PCAP",
        alert_processor=processor,
    )
    try:
        for _ in range(200):
            if session._stream_error is not None:
                break
            time.sleep(0.01)
        else:
            pytest.fail("malformed TShark output was not reported")

        with pytest.raises(LiveCaptureError, match="could not process live packet"):
            session.stop()
    finally:
        session.cleanup()


@pytest.mark.parametrize(
    ("interface", "port"),
    [
        ("eth0", -1),
        ("eth0", 65_536),
        ("any", None),
    ],
)
def test_capture_rejects_invalid_interface_or_limits(
    tmp_path: Path,
    interface: str,
    port: int | None,
) -> None:
    executable = _write_fake_dumpcap(tmp_path)

    with pytest.raises(LiveCaptureError):
        start_live_capture(interface, port, executable=executable)


def _write_fake_dumpcap(directory: Path) -> Path:
    executable = directory / "dumpcap"
    executable.write_text(
        """#!/usr/bin/env python3
import json
import os
import signal
import sys
import time
from pathlib import Path

def finish(*_):
    args = sys.argv[1:]
    base = Path(args[args.index("-w") + 1])
    capture_path = base.with_name(f"{base.stem}_00001_20261203123456{base.suffix}")
    capture_path.write_bytes(b"synthetic capture")
    print(capture_path, flush=True)
    raise SystemExit(0)

signal.signal(signal.SIGINT, finish)

if sys.argv[1:] == ["-D"]:
    print("1. lo (Loopback interface)")
    print("2. eth0 (Ethernet)")
    print("3. any (Pseudo-device)")
    print("4. rpcap://remote.example/eth0 (Remote)")
    print("5. TCP@192.0.2.1:2002 (Remote)")
    print("6. wlan0mon (Monitor mode)")
    print("7. - (Standard input)")
    raise SystemExit(0)

args = sys.argv[1:]
args_file = os.environ.get("PACKETSCOPE_FAKE_CAPTURE_ARGS")
if args_file:
    Path(args_file).write_text(json.dumps(args), encoding="utf-8")
packet_line = os.environ.get("PACKETSCOPE_FAKE_CAPTURE_LINE")
if packet_line:
    print(packet_line, flush=True)
while True:
    time.sleep(0.05)
""",
        encoding="utf-8",
    )
    executable.chmod(executable.stat().st_mode | 0o111)
    return executable


def _tshark_syn_line(destination_port: int, second: int) -> str:
    return "\t".join(
        [
            f"{second}.000000000",
            "192.0.2.10",
            "",
            "198.51.100.10",
            "",
            "40000",
            "",
            str(destination_port),
            "",
            "6",
            "",
            "0x0002",
            "",
            "",
            "",
            "",
            "",
        ]
    )


def _write_fake_tshark(directory: Path) -> Path:
    executable = directory / "tshark"
    executable.write_text(
        """#!/usr/bin/env python3
import json
import os
import signal
import sys
import time
from pathlib import Path

def finish(*_):
    args = sys.argv[1:]
    base = Path(args[args.index("-w") + 1])
    capture_path = base.with_name(f"{base.stem}_00001_20261203123456{base.suffix}")
    capture_path.write_bytes(b"synthetic capture")
    raise SystemExit(0)

signal.signal(signal.SIGINT, finish)
args = sys.argv[1:]
args_file = os.environ.get("PACKETSCOPE_FAKE_CAPTURE_ARGS")
if args_file:
    Path(args_file).write_text(json.dumps(args), encoding="utf-8")
packet_line = os.environ.get("PACKETSCOPE_FAKE_CAPTURE_LINE")
if packet_line:
    print(packet_line, flush=True)
while True:
    time.sleep(0.05)
""",
        encoding="utf-8",
    )
    executable.chmod(executable.stat().st_mode | 0o111)
    return executable
