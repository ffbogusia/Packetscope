import struct
import sys
from ipaddress import ip_address
from pathlib import Path

import pytest

from packetscope import (
    CaptureTimestamp,
    PacketRecord,
    ParserExecutionError,
    ParserLaunchError,
    ParserOutputError,
    RustPcapParser,
)


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
RUST_PARSER = (
    REPOSITORY_ROOT
    / "rust"
    / "packetscope-parser"
    / "target"
    / "debug"
    / "packetscope-parser"
)


def test_rust_parser_streams_tcp_and_udp_records(tmp_path: Path) -> None:
    capture_path = tmp_path / "synthetic capture.pcap"
    capture_path.write_bytes(_pcap_with_tcp_syn_and_udp())

    records = list(RustPcapParser(RUST_PARSER).iter_records(capture_path))

    assert records == [
        PacketRecord(
            timestamp=CaptureTimestamp(seconds=1, nanoseconds=500_000_000),
            source_ip=ip_address("192.0.2.10"),
            destination_ip=ip_address("198.51.100.20"),
            source_port=40_000,
            destination_port=443,
            protocol="tcp",
            protocol_number=6,
            tcp_flags=0x02,
        ),
        PacketRecord(
            timestamp=CaptureTimestamp(seconds=2, nanoseconds=0),
            source_ip=ip_address("192.0.2.53"),
            destination_ip=ip_address("198.51.100.53"),
            source_port=53_000,
            destination_port=53,
            protocol="udp",
            protocol_number=17,
            tcp_flags=None,
        ),
    ]


def test_rust_parser_extracts_http_request_uri_into_jsonl_record(
    tmp_path: Path,
) -> None:
    capture_path = tmp_path / "http.pcap"
    capture_path.write_bytes(_pcap_with_http_request())

    records = list(RustPcapParser(RUST_PARSER).iter_records(capture_path))

    assert len(records) == 1
    assert records[0].http_uri == "/rdxr020304.dat"


def test_rust_parser_reports_invalid_capture(tmp_path: Path) -> None:
    capture_path = tmp_path / "invalid.pcap"
    capture_path.write_bytes(b"not a capture")

    with pytest.raises(ParserExecutionError, match="invalid or incomplete capture"):
        list(RustPcapParser(RUST_PARSER).iter_records(capture_path))


def test_rust_parser_reports_missing_executable(tmp_path: Path) -> None:
    capture_path = tmp_path / "capture.pcap"
    capture_path.write_bytes(b"")

    with pytest.raises(ParserLaunchError, match="could not start Rust parser"):
        list(
            RustPcapParser(tmp_path / "missing-parser").iter_records(capture_path)
        )


def test_rust_parser_rejects_non_json_output(tmp_path: Path) -> None:
    fake_parser = tmp_path / "fake_parser.py"
    fake_parser.write_text("print('not-json')\n", encoding="utf-8")

    with pytest.raises(ParserOutputError, match="invalid JSON"):
        list(RustPcapParser(sys.executable).iter_records(fake_parser))


def test_packet_record_rejects_invalid_timestamp_and_addresses() -> None:
    payload = {
        "timestamp": {"seconds": 0, "nanoseconds": 1_000_000_000},
        "source_ip": "not-an-ip",
        "destination_ip": "198.51.100.20",
        "source_port": 40_000,
        "destination_port": 443,
        "protocol": "tcp",
        "protocol_number": 6,
        "tcp_flags": 2,
    }

    with pytest.raises(ValueError, match="nanoseconds"):
        PacketRecord.from_json_value(payload)

    payload["timestamp"] = None
    with pytest.raises(ValueError, match="source_ip"):
        PacketRecord.from_json_value(payload)


def _pcap_with_tcp_syn_and_udp() -> bytes:
    ethernet = bytes.fromhex("000102030405060708090a0b0800")
    tcp_ipv4 = bytes(
        [
            0x45,
            0,
            0,
            40,
            0,
            1,
            0,
            0,
            64,
            6,
            0,
            0,
            192,
            0,
            2,
            10,
            198,
            51,
            100,
            20,
        ]
    )
    tcp = struct.pack("!HHIIHHHH", 40_000, 443, 1, 0, 0x5002, 8192, 0, 0)
    tcp_frame = ethernet + tcp_ipv4 + tcp

    udp_ipv4 = bytes(
        [
            0x45,
            0,
            0,
            28,
            0,
            1,
            0,
            0,
            64,
            17,
            0,
            0,
            192,
            0,
            2,
            53,
            198,
            51,
            100,
            53,
        ]
    )
    udp = struct.pack("!HHHH", 53_000, 53, 8, 0)
    udp_frame = ethernet + udp_ipv4 + udp

    global_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65_535, 1)
    tcp_header = struct.pack("<IIII", 1, 500_000, len(tcp_frame), len(tcp_frame))
    udp_header = struct.pack("<IIII", 2, 0, len(udp_frame), len(udp_frame))
    return global_header + tcp_header + tcp_frame + udp_header + udp_frame


def _pcap_with_http_request() -> bytes:
    uri = b"GET /rdxr020304.dat HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ethernet = bytes.fromhex("000102030405060708090a0b0800")
    ipv4 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        40 + len(uri),
        1,
        0,
        64,
        6,
        0,
        bytes([192, 0, 2, 10]),
        bytes([198, 51, 100, 20]),
    )
    tcp = struct.pack("!HHIIHHHH", 40_000, 80, 1, 0, 0x5010, 8192, 0, 0)
    frame = ethernet + ipv4 + tcp + uri
    global_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65_535, 1)
    packet_header = struct.pack("<IIII", 1, 0, len(frame), len(frame))
    return global_header + packet_header + frame
