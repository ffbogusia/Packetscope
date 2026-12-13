import json
from dataclasses import replace
from ipaddress import ip_address, ip_network

import pytest

import packetscope.signatures as signature_module
from packetscope.analysis import analyze_records
from packetscope.models import CaptureTimestamp, PacketRecord
from packetscope.signatures import (
    SignatureAlert,
    SignatureAlertLimitError,
    SignatureRuleEngine,
    SignatureRuleError,
    parse_home_networks,
    parse_signature_rules,
    signature_alerts_jsonl,
    signature_rules_jsonl,
)


SURICATA_RULE = (
    'alert http $HOME_NET any -> $EXTERNAL_NET any '
    '(msg:"ET MALWARE Rdxrp.com Traffic"; flow: to_server,established; '
    'content:"/rdxr020304.dat"; nocase; http_uri; '
    'classtype:trojan-activity; sid:2001311; rev:8; '
    'reference:url,www.example.test; metadata:created_at 2010_07_30, '
    'updated_at 2019_08_14; '
    'threshold: type limit, track by_src, count 1, seconds 360;)'
)


def test_suricata_rule_parses_and_serializes_as_jsonl() -> None:
    rule, = parse_signature_rules(f"#disabled\n{SURICATA_RULE}\n")

    assert rule.message == "ET MALWARE Rdxrp.com Traffic"
    assert rule.sid == 2_001_311
    assert rule.revision == 8
    assert rule.content == "/rdxr020304.dat"
    assert rule.nocase
    assert rule.http_uri
    assert rule.to_server
    assert rule.established
    assert rule.references == ("url,www.example.test",)
    assert rule.threshold is not None
    assert rule.threshold.count == 1
    assert rule.threshold.seconds == 360
    parsed_jsonl = json.loads(signature_rules_jsonl((rule,)))
    assert parsed_jsonl["sid"] == 2_001_311
    assert parsed_jsonl["source"]["network"] == "$HOME_NET"
    assert parsed_jsonl["threshold"]["seconds"] == 360


def test_commented_alert_lines_remain_disabled() -> None:
    assert parse_signature_rules(f"#alert {SURICATA_RULE.split(' ', 1)[1]}") == ()


def test_signature_engine_matches_http_uri_and_limits_alerts_by_source() -> None:
    rule, = parse_signature_rules(SURICATA_RULE)
    home_networks = (ip_network("192.0.2.0/24"),)
    engine = SignatureRuleEngine((rule,), home_networks)
    matching = _http_packet(1, "/RDXR020304.DAT")

    engine.observe(matching)
    engine.observe(_http_packet(100, "/rdxr020304.dat"))
    engine.observe(_http_packet(362, "/rdxr020304.dat"))
    engine.observe(_http_packet(400, "/other.dat"))

    assert len(engine.alerts) == 2
    alert_lines = signature_alerts_jsonl(engine.alerts).splitlines()
    assert len(alert_lines) == 2
    first_alert = json.loads(alert_lines[0])
    assert first_alert["event_type"] == "alert"
    assert first_alert["sid"] == 2_001_311
    assert first_alert["http_uri"] == "/RDXR020304.DAT"


def test_signature_engine_caps_alerts_and_serializes_missing_timestamps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rule, = parse_signature_rules(
        SURICATA_RULE.replace(
            "threshold: type limit, track by_src, count 1, seconds 360;", ""
        )
    )
    rule = replace(rule, threshold=None)
    record = replace(_http_packet(1, "/rdxr020304.dat"), timestamp=None)
    monkeypatch.setattr(signature_module, "MAX_SIGNATURE_ALERTS", 1)
    engine = SignatureRuleEngine((rule,), (ip_network("192.0.2.0/24"),))

    engine.observe(record)
    assert json.loads(signature_alerts_jsonl(engine.alerts))["timestamp"] is None

    with pytest.raises(SignatureAlertLimitError, match="1-alert limit"):
        engine.observe(record)


def test_analysis_runs_signature_rules_on_parser_records() -> None:
    rule, = parse_signature_rules(SURICATA_RULE)
    record = _http_packet(1, "/rdxr020304.dat")

    analysis = analyze_records(
        [record],
        signature_rules=(rule,),
        home_networks=(ip_network("192.0.2.0/24"),),
    )

    assert len(analysis.alerts) == 1
    assert isinstance(analysis.alerts[0], SignatureAlert)
    assert analysis.alerts[0].rule.sid == 2_001_311


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        (
            SURICATA_RULE.replace("content:", "flowbits: set,foo; content:"),
            "unsupported option",
        ),
        (
            SURICATA_RULE.replace("http_uri;", ""),
            "http_uri buffer",
        ),
        (
            SURICATA_RULE.replace("$HOME_NET", "$EXTERNAL_NET", 1),
            "flow to_server requires",
        ),
        (
            SURICATA_RULE.replace("sid:2001311", "sid:not-a-number"),
            "positive integer",
        ),
    ],
)
def test_signature_parser_rejects_unsupported_or_malformed_rules(
    rule: str, message: str
) -> None:
    with pytest.raises(SignatureRuleError, match=message):
        parse_signature_rules(rule)


def test_home_network_parser_validates_cidrs() -> None:
    assert parse_home_networks("192.0.2.1/24") == (
        ip_network("192.0.2.0/24"),
    )
    with pytest.raises(SignatureRuleError, match="invalid HOME_NET"):
        parse_home_networks("not-a-network")


def _http_packet(second: int, uri: str) -> PacketRecord:
    return PacketRecord(
        timestamp=CaptureTimestamp(second, 0),
        source_ip=ip_address("192.0.2.10"),
        destination_ip=ip_address("198.51.100.20"),
        source_port=40_000,
        destination_port=80,
        protocol="tcp",
        protocol_number=6,
        tcp_flags=0x10,
        http_uri=uri,
    )
