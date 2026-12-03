from ipaddress import ip_address

import pytest

from packetscope import (
    CaptureTimestamp,
    DetectionAlert,
    DetectionConfig,
    DetectionEngine,
    PacketRecord,
)
from packetscope.models import IpAddress


SOURCE = ip_address("192.0.2.10")
TARGET = ip_address("198.51.100.20")
OTHER_TARGET = ip_address("198.51.100.30")


def test_detects_tcp_syn_scan_and_includes_port_evidence() -> None:
    config = DetectionConfig(
        port_scan_window_seconds=60,
        port_scan_min_distinct_ports=3,
        connection_rate_min_records=100,
    )
    records = [
        _packet(second, destination_port=port, tcp_flags=0x02)
        for second, port in ((1, 22), (2, 80), (3, 443))
    ]

    alerts = list(DetectionEngine(config).detect(records))

    assert alerts == [
        DetectionAlert(
            rule="tcp_port_scan",
            source_ip=SOURCE,
            destination_ip=TARGET,
            start_timestamp=CaptureTimestamp(1, 0),
            end_timestamp=CaptureTimestamp(3, 0),
            window_seconds=60,
            observed_count=3,
            evidence=tuple(records),
            observed_ports=(22, 80, 443),
        )
    ]


def test_detection_engine_resets_between_capture_iterables() -> None:
    config = DetectionConfig(
        port_scan_min_distinct_ports=2,
        connection_rate_min_records=100,
    )
    records = [
        _packet(1, destination_port=22, tcp_flags=0x02),
        _packet(2, destination_port=80, tcp_flags=0x02),
    ]
    engine = DetectionEngine(config)

    first = list(engine.detect(records))
    second = list(engine.detect(records))

    assert first == second


def test_benign_tcp_traffic_does_not_trigger_port_scan() -> None:
    config = DetectionConfig(port_scan_min_distinct_ports=3)
    records = [
        _packet(1, destination_port=22, tcp_flags=0x02),
        _packet(2, destination_port=80, tcp_flags=0x12),
        _packet(3, destination_port=443, tcp_flags=0x10),
        _packet(4, destination_port=53, tcp_flags=0x02, destination_ip=OTHER_TARGET),
    ]

    assert list(DetectionEngine(config).detect(records)) == []


def test_port_scan_requires_ports_inside_the_configured_window() -> None:
    config = DetectionConfig(
        port_scan_window_seconds=2,
        port_scan_min_distinct_ports=3,
        connection_rate_min_records=100,
    )
    records = [
        _packet(1, destination_port=22, tcp_flags=0x02),
        _packet(2, destination_port=80, tcp_flags=0x02),
        _packet(4, destination_port=443, tcp_flags=0x02),
    ]

    assert list(DetectionEngine(config).detect(records)) == []


def test_detects_unusual_connection_rate_and_counts_destinations() -> None:
    config = DetectionConfig(
        port_scan_min_distinct_ports=65_536,
        connection_rate_window_seconds=10,
        connection_rate_min_records=3,
    )
    records = [
        _packet(1, destination_port=443, protocol="tcp", tcp_flags=0x02),
        _packet(2, destination_port=53, protocol="udp", tcp_flags=None),
        _packet(
            3,
            destination_port=443,
            protocol="tcp",
            tcp_flags=0x02,
            destination_ip=OTHER_TARGET,
        ),
    ]

    alerts = list(DetectionEngine(config).detect(records))

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule == "unusual_connection_rate"
    assert alert.source_ip == SOURCE
    assert alert.destination_ip is None
    assert alert.start_timestamp == CaptureTimestamp(1, 0)
    assert alert.end_timestamp == CaptureTimestamp(3, 0)
    assert alert.observed_count == 3
    assert alert.distinct_destination_count == 2
    assert alert.evidence == tuple(records)


def test_benign_connection_rate_below_threshold_does_not_alert() -> None:
    config = DetectionConfig(connection_rate_min_records=3)
    records = [
        _packet(1, destination_port=443),
        _packet(2, destination_port=443),
    ]

    assert list(DetectionEngine(config).detect(records)) == []


def test_connection_rate_ignores_records_without_timestamps_or_ports() -> None:
    config = DetectionConfig(connection_rate_min_records=1)
    records = [
        _packet(1, destination_port=None),
        _packet(None, destination_port=443),
    ]

    assert list(DetectionEngine(config).detect(records)) == []


def test_detection_requires_records_to_be_time_ordered() -> None:
    records = [_packet(2, destination_port=443), _packet(1, destination_port=80)]

    with pytest.raises(ValueError, match="ordered by timestamp"):
        list(DetectionEngine().detect(records))


@pytest.mark.parametrize(
    ("config", "message"),
    [
        ({"port_scan_window_seconds": 0}, "port_scan_window_seconds"),
        ({"port_scan_min_distinct_ports": 0}, "port_scan_min_distinct_ports"),
        ({"connection_rate_window_seconds": 0}, "connection_rate_window_seconds"),
        ({"connection_rate_min_records": 0}, "connection_rate_min_records"),
        ({"connection_rate_min_records": True}, "connection_rate_min_records"),
    ],
)
def test_detection_config_rejects_non_positive_values(
    config: dict[str, int], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        DetectionConfig(**config)


def _packet(
    second: int | None,
    *,
    destination_port: int | None,
    protocol: str = "tcp",
    tcp_flags: int | None = 0x02,
    destination_ip: IpAddress = TARGET,
) -> PacketRecord:
    return PacketRecord(
        timestamp=(
            CaptureTimestamp(second, 0) if second is not None else None
        ),
        source_ip=SOURCE,
        destination_ip=destination_ip,
        source_port=40_000 if destination_port is not None else None,
        destination_port=destination_port,
        protocol=protocol,
        protocol_number=6 if protocol == "tcp" else 17,
        tcp_flags=tcp_flags,
    )
