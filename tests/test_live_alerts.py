from ipaddress import ip_network

import pytest

from packetscope.detections import DetectionAlert, DetectionConfig
from packetscope.live_alerts import LiveAlertProcessor, parse_tshark_record
from packetscope.models import CaptureTimestamp, PacketRecord
from packetscope.rules import CaptureRule, RuleAlert
from packetscope.signatures import SignatureAlert, parse_signature_rules


def test_tshark_fields_are_converted_to_normalized_packet_records() -> None:
    record = parse_tshark_record(_tshark_line("/sample?q=1"))

    assert record is not None
    assert record.timestamp == CaptureTimestamp(1, 123_456_000)
    assert str(record.source_ip) == "192.0.2.10"
    assert str(record.destination_ip) == "198.51.100.10"
    assert record.source_port == 40_000
    assert record.destination_port == 80
    assert record.protocol == "tcp"
    assert record.tcp_flags == 0x10
    assert record.http_uri == "/sample?q=1"


def test_tshark_reassembled_http_uri_is_used_without_single_packet_payload() -> None:
    fields = _tshark_line("/split-request").split("\t")
    fields[15] = ""

    record = parse_tshark_record("\t".join(fields))

    assert record is not None
    assert record.http_uri == "/split-request"


def test_tshark_non_ip_packets_are_ignored_and_malformed_records_rejected() -> None:
    assert parse_tshark_record("\t" * 16) is None

    with pytest.raises(ValueError, match="expected 17"):
        parse_tshark_record("not a TShark record")


def test_live_processor_emits_detection_custom_and_http_alerts_incrementally() -> None:
    processor = LiveAlertProcessor(
        rules=(CaptureRule(name="Repeated source", min_matches=2),),
        signature_rules=parse_signature_rules(
            'alert http $HOME_NET any -> $EXTERNAL_NET any '
            '(msg:"URI match"; flow: to_server,established; content:"/match"; '
            "nocase; http_uri; classtype:trojan-activity; sid:1; rev:1;)"
        ),
        home_networks=(ip_network("192.0.2.0/24"),),
        config=DetectionConfig(
            port_scan_min_distinct_ports=2,
            connection_rate_min_records=100,
        ),
        max_records=10,
    )

    processor.observe(_packet(1, 22, flags=0x02))
    processor.observe(_packet(2, 23, flags=0x02))
    processor.observe(_packet(3, 80, flags=0x10, uri="/MATCH"))

    snapshot = processor.snapshot()
    assert snapshot.processed_records == 3
    assert snapshot.total_alert_count == 3
    assert {type(alert) for alert in snapshot.alerts} == {
        DetectionAlert,
        RuleAlert,
        SignatureAlert,
    }


def test_live_processor_stops_alert_work_at_record_limit() -> None:
    processor = LiveAlertProcessor(max_records=1)

    processor.observe(_packet(1, 80, flags=0x10))
    processor.observe(_packet(2, 80, flags=0x10))

    snapshot = processor.snapshot()
    assert snapshot.processed_records == 1
    assert any("1-packet limit" in warning for warning in snapshot.warnings)


def _tshark_line(uri: str) -> str:
    fields = [
        "1.123456000",
        "192.0.2.10",
        "",
        "198.51.100.10",
        "",
        "40000",
        "",
        "80",
        "",
        "6",
        "",
        "0x0010",
        "",
        "",
        "",
        f"GET {uri} HTTP/1.1\r\n".encode().hex(),
        uri,
    ]
    return "\t".join(fields)


def _packet(
    second: int,
    destination_port: int,
    *,
    flags: int,
    uri: str | None = None,
) -> PacketRecord:
    payload = f"GET {uri} HTTP/1.1\r\n".encode().hex() if uri is not None else ""
    parsed = parse_tshark_record(
        "\t".join(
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
                f"0x{flags:04x}",
                "",
                "",
                "",
                payload,
                uri or "",
            ]
        )
    )
    assert parsed is not None
    return parsed
