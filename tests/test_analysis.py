from ipaddress import ip_address

import pytest

from packetscope.analysis import AnalysisLimitError, analyze_records
from packetscope.models import CaptureTimestamp, PacketRecord
from packetscope.rules import CaptureRule, RuleAlert


def test_analyze_records_summarizes_counts_and_keeps_a_bounded_sample() -> None:
    records = [
        _packet("192.0.2.1", "198.51.100.1", "tcp"),
        _packet("192.0.2.1", "198.51.100.2", "udp"),
        _packet("192.0.2.2", "198.51.100.1", "tcp"),
    ]

    analysis = analyze_records(records, sample_limit=2)

    assert analysis.record_count == 3
    assert analysis.distinct_source_count == 2
    assert analysis.distinct_destination_count == 2
    assert analysis.protocol_counts == (("tcp", 2), ("udp", 1))
    assert analysis.top_sources == ((ip_address("192.0.2.1"), 2), (ip_address("192.0.2.2"), 1))
    assert analysis.top_destinations == (
        (ip_address("198.51.100.1"), 2),
        (ip_address("198.51.100.2"), 1),
    )
    assert analysis.sample_records == tuple(records[:2])


def test_analyze_records_enforces_capture_record_limit() -> None:
    records = [
        _packet("192.0.2.1", "198.51.100.1", "tcp"),
        _packet("192.0.2.2", "198.51.100.2", "udp"),
    ]

    with pytest.raises(AnalysisLimitError, match="1-record analysis limit"):
        analyze_records(records, max_records=1)


def test_analyze_records_applies_custom_rules_in_the_same_pass() -> None:
    record = _packet("192.0.2.1", "198.51.100.1", "tcp")

    analysis = analyze_records(
        [record],
        rules=(CaptureRule(name="HTTPS", protocol="tcp", destination_port=443),),
    )

    assert analysis.alerts == (
        RuleAlert(
            rule_name="HTTPS",
            source_ip=ip_address("192.0.2.1"),
            destination_ip=ip_address("198.51.100.1"),
            start_timestamp=CaptureTimestamp(1, 0),
            end_timestamp=CaptureTimestamp(1, 0),
            window_seconds=60,
            observed_count=1,
            evidence=(record,),
        ),
    )


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"sample_limit": -1}, "sample_limit"),
        ({"max_records": 0}, "max_records"),
    ],
)
def test_analyze_records_validates_resource_limits(
    kwargs: dict[str, int], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        analyze_records([], **kwargs)


def _packet(source: str, destination: str, protocol: str) -> PacketRecord:
    return PacketRecord(
        timestamp=CaptureTimestamp(1, 0),
        source_ip=ip_address(source),
        destination_ip=ip_address(destination),
        source_port=40_000,
        destination_port=443,
        protocol=protocol,
        protocol_number=6 if protocol == "tcp" else 17,
        tcp_flags=0x02 if protocol == "tcp" else None,
    )
