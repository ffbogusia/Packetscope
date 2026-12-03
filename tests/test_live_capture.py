import json
import time
from pathlib import Path
from unittest.mock import Mock

import pytest

from packetscope.live_capture import (
    CAPTURE_SNAPLEN_BYTES,
    MAX_CAPTURE_FILE_BYTES,
    CaptureInterface,
    LiveCaptureError,
    list_capture_interfaces,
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
    args_file = tmp_path / "capture-args.json"
    monkeypatch.setenv("PACKETSCOPE_FAKE_CAPTURE_ARGS", str(args_file))

    session = start_live_capture(
        "eth0",
        port,
        30,
        executable=executable,
    )
    capture_path = session.capture_path
    try:
        for _ in range(200):
            if args_file.is_file() and capture_path.is_file():
                break
            time.sleep(0.01)
        else:
            pytest.fail("fake dumpcap did not start")
        assert session.stop() == capture_path
        args = json.loads(args_file.read_text(encoding="utf-8"))
    finally:
        session.cleanup()

    assert args[args.index("-i") + 1] == "eth0"
    assert "-p" in args
    assert args[args.index("-s") + 1] == str(CAPTURE_SNAPLEN_BYTES)
    assert args[args.index("-a") + 1] == "duration:30"
    size_index = args.index("-a", args.index("-a") + 1)
    assert args[size_index + 1] == f"filesize:{MAX_CAPTURE_FILE_BYTES // 1024}"
    if expected_filter is None:
        assert "-f" not in args
    else:
        assert args[args.index("-f") : args.index("-f") + 2] == expected_filter
    assert not capture_path.exists()


@pytest.mark.parametrize(
    ("interface", "port", "duration"),
    [
        ("eth0", -1, 10),
        ("eth0", 65_536, 10),
        ("eth0", None, 0),
        ("eth0", None, 301),
        ("any", None, 10),
    ],
)
def test_capture_rejects_invalid_interface_or_limits(
    tmp_path: Path,
    interface: str,
    port: int | None,
    duration: int,
) -> None:
    executable = _write_fake_dumpcap(tmp_path)

    with pytest.raises(LiveCaptureError):
        start_live_capture(interface, port, duration, executable=executable)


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

signal.signal(signal.SIGINT, lambda *_: sys.exit(0))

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
Path(args[args.index("-w") + 1]).write_bytes(b"synthetic capture")
while True:
    time.sleep(0.05)
""",
        encoding="utf-8",
    )
    executable.chmod(executable.stat().st_mode | 0o111)
    return executable
