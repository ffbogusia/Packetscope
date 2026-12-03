import json
from ipaddress import ip_address

import pytest

from packetscope.models import CaptureTimestamp, PacketRecord
from packetscope.rules import (
    MAX_RULE_FILE_SIZE_BYTES,
    CaptureRule,
    CaptureRuleEngine,
    RuleValidationError,
    dump_rules_json,
    load_rules_json,
)
from packetscope.models import IpAddress


SOURCE = ip_address("192.0.2.10")
TARGET = ip_address("198.51.100.20")


def test_rule_json_round_trip_supports_all_ports_and_protocols() -> None:
    rules = load_rules_json(
        json.dumps(
            [
                {
                    "name": "All traffic",
                    "protocol": None,
                    "source_port": None,
                    "destination_port": None,
                }
            ]
        )
    )

    assert rules == (
        CaptureRule(
            name="All traffic",
            protocol=None,
            source_port=None,
            destination_port=None,
        ),
    )
    assert load_rules_json(dump_rules_json(rules)) == rules


def test_rule_engine_matches_port_and_threshold_and_returns_evidence() -> None:
    rule = CaptureRule(
        name="Repeated SSH",
        protocol="tcp",
        destination_port=22,
        window_seconds=5,
        min_matches=2,
    )
    records = [
        _packet(1, destination_port=22),
        _packet(2, destination_port=443),
        _packet(3, destination_port=22),
        _packet(4, destination_port=22),
    ]
    engine = CaptureRuleEngine((rule,))

    for record in records:
        engine.observe(record)

    assert len(engine.alerts) == 1
    alert = engine.alerts[0]
    assert alert.rule_name == "Repeated SSH"
    assert alert.source_ip == SOURCE
    assert alert.destination_ip == TARGET
    assert alert.observed_count == 2
    assert alert.start_timestamp == CaptureTimestamp(1, 0)
    assert alert.end_timestamp == CaptureTimestamp(3, 0)
    assert alert.evidence == (records[0], records[2])


def test_rule_engine_does_not_match_unselected_port_or_protocol() -> None:
    engine = CaptureRuleEngine(
        (
            CaptureRule(
                name="TCP SSH",
                protocol="tcp",
                destination_port=22,
            ),
        )
    )

    engine.observe(_packet(1, destination_port=22, protocol="udp"))
    engine.observe(_packet(2, destination_port=443, protocol="tcp"))

    assert engine.alerts == ()


def test_rule_engine_requires_matches_to_fall_inside_the_window() -> None:
    engine = CaptureRuleEngine(
        (
            CaptureRule(
                name="Short burst",
                destination_port=22,
                window_seconds=2,
                min_matches=2,
            ),
        )
    )

    engine.observe(_packet(1, destination_port=22))
    engine.observe(_packet(4, destination_port=22))

    assert engine.alerts == ()


def test_rule_engine_groups_matches_by_source() -> None:
    second_source = ip_address("192.0.2.11")
    engine = CaptureRuleEngine(
        (
            CaptureRule(name="Two matches", min_matches=2),
        )
    )

    engine.observe(_packet(1, destination_port=22))
    engine.observe(_packet(2, destination_port=22, source_ip=second_source))

    assert engine.alerts == ()


def test_rule_import_rejects_unknown_fields_without_evaluating_them() -> None:
    payload = json.dumps(
        [
            {
                "name": "Unsafe",
                "python": "__import__('os').system('echo should-not-run')",
            }
        ]
    )

    with pytest.raises(RuleValidationError, match="unknown rule field"):
        load_rules_json(payload)


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ('{"name":"not-an-array"}', "JSON array"),
        ('[{"name":"Invalid", "destination_port":70000}]', "destination_port"),
        ('[{"name":"Invalid", "protocol":"shell"}]', "protocol"),
        ('[{"name":"Same"},{"name":"same"}]', "unique"),
        ("not JSON", "invalid rule JSON"),
    ],
)
def test_rule_import_rejects_invalid_data(payload: str, message: str) -> None:
    with pytest.raises(RuleValidationError, match=message):
        load_rules_json(payload)


def test_rule_import_enforces_file_size() -> None:
    with pytest.raises(RuleValidationError, match="exceeds"):
        load_rules_json(b" " * (MAX_RULE_FILE_SIZE_BYTES + 1))


def _packet(
    second: int,
    *,
    destination_port: int,
    protocol: str = "tcp",
    source_ip: IpAddress = SOURCE,
) -> PacketRecord:
    return PacketRecord(
        timestamp=CaptureTimestamp(second, 0),
        source_ip=source_ip,
        destination_ip=TARGET,
        source_port=40_000,
        destination_port=destination_port,
        protocol=protocol,
        protocol_number=6 if protocol == "tcp" else 17,
        tcp_flags=0x02 if protocol == "tcp" else None,
    )
