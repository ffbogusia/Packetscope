from collections.abc import Iterator
from datetime import datetime
from ipaddress import ip_address
import os
from pathlib import Path

import packetscope.live_dashboard as live_dashboard_module
from packetscope.detections import DetectionAlert
from packetscope.live_alerts import LiveAlertSnapshot
from packetscope.live_capture import CaptureFileInfo, CaptureInterface
from packetscope.models import CaptureTimestamp, PacketRecord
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
    assert any(
        element.label == "Maximum packets for live and final analysis"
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


def test_archive_files_can_be_selected_and_analyzed_in_capture_order(
    tmp_path: Path,
    monkeypatch,
) -> None:
    executable = _write_fake_dumpcap(tmp_path, success=True)
    monkeypatch.setenv("PACKETSCOPE_DUMPCAP", str(executable))
    archive = tmp_path / "PCAP"
    archive.mkdir()
    older = archive / "older.pcap"
    newer = archive / "newer.pcap"
    older.write_bytes(b"old")
    newer.write_bytes(b"new")
    os.utime(older, (1, 1))
    os.utime(newer, (2, 2))
    captures = (
        CaptureFileInfo(newer, 3, datetime.fromtimestamp(2).astimezone()),
        CaptureFileInfo(older, 3, datetime.fromtimestamp(1).astimezone()),
    )
    monkeypatch.setattr(live_dashboard_module, "list_capture_files", lambda: captures)
    monkeypatch.setattr(
        live_dashboard_module, "capture_storage_usage", lambda: (6, 2)
    )
    parser_executable = tmp_path / "parser"
    parser_executable.touch()
    monkeypatch.setattr(
        live_dashboard_module,
        "resolve_parser_executable",
        lambda: parser_executable,
    )
    parsed_files: list[str] = []

    class FakeParser:
        def __init__(self, executable: Path) -> None:
            self.executable = executable

        def iter_records(self, capture_path: Path) -> Iterator[PacketRecord]:
            parsed_files.append(capture_path.name)
            yield _packet(1 if capture_path == older else 2)

    monkeypatch.setattr(live_dashboard_module, "RustPcapParser", FakeParser)
    app = AppTest.from_file(str(APP_FILE)).run()

    archive_picker = next(
        widget
        for widget in app.multiselect
        if widget.label == "Choose archived captures to analyze"
    )
    archive_picker.set_value(["newer.pcap", "older.pcap"])
    app = app.run()
    analyze_button = next(
        button
        for button in app.button
        if button.label == "Analyze selected captures"
    )
    app = analyze_button.click().run()

    assert not app.exception
    assert parsed_files == ["older.pcap", "newer.pcap"], [
        error.value for error in app.error
    ]
    assert any("PCAP archive (2 file(s))" in header.value for header in app.header)


def test_live_dashboard_displays_alerts_while_capture_is_running(
    monkeypatch,
) -> None:
    record = _packet(1)
    assert record.timestamp is not None
    alert = DetectionAlert(
        rule="tcp_port_scan",
        source_ip=record.source_ip,
        destination_ip=record.destination_ip,
        start_timestamp=record.timestamp,
        end_timestamp=record.timestamp,
        window_seconds=60,
        observed_count=20,
        evidence=(record,),
        observed_ports=(22, 80),
    )
    snapshot = LiveAlertSnapshot(
        processed_records=100,
        total_alert_count=1,
        alerts=(alert,),
        warnings=(),
    )

    class FakeSession:
        interface = CaptureInterface("eth0", "Ethernet")
        is_running = True
        seconds_elapsed = 4
        alert_snapshot = snapshot

    monkeypatch.setattr(live_dashboard_module, "LiveCaptureSession", FakeSession)
    monkeypatch.setattr(
        live_dashboard_module,
        "list_capture_interfaces",
        lambda: (CaptureInterface("eth0", "Ethernet"),),
    )
    monkeypatch.setattr(
        live_dashboard_module, "capture_storage_usage", lambda: (0, 0)
    )
    monkeypatch.setattr(live_dashboard_module, "list_capture_files", lambda: ())
    app = AppTest.from_file(str(APP_FILE))
    app.session_state["live_capture"] = FakeSession()
    app = app.run()

    assert not app.exception
    assert any("Live alerts (1)" == element.value for element in app.subheader)
    assert any("TCP port scan" in element.label for element in app.expander)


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


def _packet(second: int) -> PacketRecord:
    return PacketRecord(
        timestamp=CaptureTimestamp(second, 0),
        source_ip=ip_address("192.0.2.1"),
        destination_ip=ip_address("198.51.100.1"),
        source_port=40_000,
        destination_port=53,
        protocol="udp",
        protocol_number=17,
        tcp_flags=None,
    )
