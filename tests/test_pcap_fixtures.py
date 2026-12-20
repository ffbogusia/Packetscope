import subprocess
import sys
from ipaddress import ip_address
from pathlib import Path

from packetscope import CaptureTimestamp, DetectionEngine, PacketRecord, RustPcapParser


TESTS = Path(__file__).resolve().parent
FIXTURES = TESTS / "fixtures" / "pcap"
RUST_PARSER = TESTS.parent / "rust/packetscope-parser/target/debug/packetscope-parser"
CLIENT = ip_address("192.0.2.10")
SERVER = ip_address("198.51.100.20")
UDP_SERVER = ip_address("198.51.100.53")


def _records(name: str) -> list[PacketRecord]:
    return list(RustPcapParser(RUST_PARSER).iter_records(FIXTURES / name))


def test_benign_basic_fixture_produces_no_alerts() -> None:
    records = _records("benign_basic.pcap")

    assert len(records) == 8
    assert [r.timestamp for r in records] == [CaptureTimestamp(i, 0) for i in range(1, 9)]
    assert [
        (r.protocol, r.source_ip, r.destination_ip, r.source_port, r.destination_port, r.tcp_flags)
        for r in records
    ] == [
        ("tcp", CLIENT, SERVER, 40000, 80, 0x02),
        ("tcp", SERVER, CLIENT, 80, 40000, 0x12),
        ("tcp", CLIENT, SERVER, 40000, 80, 0x10),
        ("tcp", CLIENT, SERVER, 40001, 443, 0x02),
        ("tcp", SERVER, CLIENT, 443, 40001, 0x12),
        ("tcp", CLIENT, SERVER, 40001, 443, 0x10),
        ("udp", CLIENT, UDP_SERVER, 53000, 53, None),
        ("udp", UDP_SERVER, CLIENT, 53, 53000, None),
    ]
    assert list(DetectionEngine().detect(records)) == []


def test_port_scan_fixture_triggers_port_scan() -> None:
    records = _records("port_scan.pcap")
    ports = tuple(range(10000, 10020))

    assert len(records) == 20
    assert all(r.protocol == "tcp" and r.tcp_flags == 0x02 for r in records)
    assert all(r.source_ip == CLIENT and r.destination_ip == SERVER for r in records)
    assert tuple(r.destination_port for r in records) == ports
    assert records[0].timestamp == CaptureTimestamp(1, 0)
    assert records[-1].timestamp == CaptureTimestamp(20, 0)

    alerts = list(DetectionEngine().detect(records))
    assert [alert.rule for alert in alerts] == ["tcp_port_scan"]
    alert = alerts[0]
    assert alert.source_ip == CLIENT
    assert alert.destination_ip == SERVER
    assert alert.window_seconds == 60
    assert alert.observed_count == 20
    assert alert.observed_ports == ports
    assert alert.evidence == tuple(records)


def test_high_connection_rate_fixture_triggers_rate_alert() -> None:
    records = _records("high_connection_rate.pcap")

    assert len(records) == 100
    assert all(r.protocol == "tcp" and r.tcp_flags == 0x02 for r in records)
    assert all(r.source_ip == CLIENT and r.destination_ip == SERVER for r in records)
    assert [r.source_port for r in records] == list(range(40000, 40100))
    assert {r.destination_port for r in records} == {443}
    assert records[0].timestamp == CaptureTimestamp(1, 0)
    assert records[-1].timestamp == CaptureTimestamp(5, 950_000_000)

    alerts = list(DetectionEngine().detect(records))
    assert [alert.rule for alert in alerts] == ["unusual_connection_rate"]
    alert = alerts[0]
    assert alert.source_ip == CLIENT
    assert alert.destination_ip is None
    assert alert.window_seconds == 10
    assert alert.observed_count == 100
    assert alert.distinct_destination_count == 1
    assert alert.evidence == tuple(records)


def test_fixtures_are_reproducible(tmp_path: Path) -> None:
    subprocess.run([sys.executable, FIXTURES / "generate.py", tmp_path], check=True)
    for name in ("benign_basic.pcap", "port_scan.pcap", "high_connection_rate.pcap"):
        assert (tmp_path / name).read_bytes() == (FIXTURES / name).read_bytes()
