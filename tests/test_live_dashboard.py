from pathlib import Path

from streamlit.testing.v1 import AppTest


APP_FILE = Path(__file__).resolve().parents[1] / "live_app.py"


def test_live_dashboard_lists_local_interfaces_without_starting_capture(
    tmp_path: Path,
    monkeypatch,
) -> None:
    executable = _write_fake_dumpcap(tmp_path, success=True)
    monkeypatch.setenv("PACKETSCOPE_DUMPCAP", str(executable))

    app = AppTest.from_file(str(APP_FILE)).run()

    assert not app.exception
    assert app.title[0].value == "PacketScope — local live monitor"
    assert any("Start local capture" == button.label for button in app.button)
    interface_selector = next(
        element for element in app.selectbox if element.label == "Local interface"
    )
    assert interface_selector.options == [
        "lo — Loopback interface",
        "eth0 — Ethernet",
    ]
    assert not any(
        element.label == "Maximum session duration (seconds)"
        for element in app.number_input
    )
    assert any("10 GB" in caption.value for caption in app.caption)


def test_live_dashboard_explains_capture_permission_failure(
    tmp_path: Path,
    monkeypatch,
) -> None:
    executable = _write_fake_dumpcap(tmp_path, success=False)
    monkeypatch.setenv("PACKETSCOPE_DUMPCAP", str(executable))

    app = AppTest.from_file(str(APP_FILE)).run()

    assert not app.exception
    assert any("Local capture is unavailable" in error.value for error in app.error)
    assert any("will not request elevated privileges" in caption.value for caption in app.caption)
    assert any(
        "TShark uses the same capture engine" in caption.value
        for caption in app.caption
    )


def _write_fake_dumpcap(directory: Path, *, success: bool) -> Path:
    executable = directory / "dumpcap"
    if success:
        script = """#!/usr/bin/env python3
print("1. lo (Loopback interface)")
print("2. eth0 (Ethernet)")
"""
    else:
        script = """#!/usr/bin/env python3
import sys
print("Permission denied", file=sys.stderr)
raise SystemExit(1)
"""
    executable.write_text(script, encoding="utf-8")
    executable.chmod(executable.stat().st_mode | 0o111)
    return executable
