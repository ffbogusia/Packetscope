from collections import defaultdict, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Literal

from .models import CaptureTimestamp, IpAddress, PacketRecord


DetectionRule = Literal["tcp_port_scan", "unusual_connection_rate"]
_SYN = 0x02
_ACK = 0x10
_NANOSECONDS_PER_SECOND = 1_000_000_000


@dataclass(frozen=True, slots=True)
class DetectionConfig:
    port_scan_window_seconds: int = 60
    port_scan_min_distinct_ports: int = 20
    connection_rate_window_seconds: int = 10
    connection_rate_min_records: int = 100

    def __post_init__(self) -> None:
        if (
            type(self.port_scan_window_seconds) is not int
            or self.port_scan_window_seconds <= 0
        ):
            raise ValueError("port_scan_window_seconds must be positive")
        if (
            type(self.port_scan_min_distinct_ports) is not int
            or not 1 <= self.port_scan_min_distinct_ports <= 65_536
        ):
            raise ValueError("port_scan_min_distinct_ports must be between 1 and 65536")
        if (
            type(self.connection_rate_window_seconds) is not int
            or self.connection_rate_window_seconds <= 0
        ):
            raise ValueError("connection_rate_window_seconds must be positive")
        if (
            type(self.connection_rate_min_records) is not int
            or self.connection_rate_min_records <= 0
        ):
            raise ValueError("connection_rate_min_records must be positive")


@dataclass(frozen=True, slots=True)
class DetectionAlert:
    rule: DetectionRule
    source_ip: IpAddress
    destination_ip: IpAddress | None
    start_timestamp: CaptureTimestamp
    end_timestamp: CaptureTimestamp
    window_seconds: int
    observed_count: int
    evidence: tuple[PacketRecord, ...]
    observed_ports: tuple[int, ...] = ()
    distinct_destination_count: int | None = None


class DetectionEngine:
    def __init__(self, config: DetectionConfig | None = None) -> None:
        self._config = config or DetectionConfig()
        self._reset()

    def _reset(self) -> None:
        self._port_scan_windows: dict[
            tuple[IpAddress, IpAddress], dict[int, tuple[int, PacketRecord]]
        ] = defaultdict(dict)
        self._rate_windows: dict[
            IpAddress, deque[tuple[int, PacketRecord]]
        ] = defaultdict(deque)
        self._alerted_scans: set[tuple[IpAddress, IpAddress]] = set()
        self._alerted_sources: set[IpAddress] = set()
        self._previous_timestamp: int | None = None

    def observe(self, record: PacketRecord) -> tuple[DetectionAlert, ...]:
        alerts: list[DetectionAlert] = []
        timestamp = record.timestamp
        if timestamp is None:
            return ()
        current_time = _timestamp_nanoseconds(timestamp)
        if (
            self._previous_timestamp is not None
            and current_time < self._previous_timestamp
        ):
            raise ValueError("packet records must be ordered by timestamp")
        self._previous_timestamp = current_time

        if _is_tcp_syn(record) and record.destination_port is not None:
            key = (record.source_ip, record.destination_ip)
            if key not in self._alerted_scans:
                port_window = self._port_scan_windows[key]
                cutoff = (
                    current_time
                    - self._config.port_scan_window_seconds
                    * _NANOSECONDS_PER_SECOND
                )
                for port, (event_time, _) in tuple(port_window.items()):
                    if event_time < cutoff:
                        del port_window[port]
                port_window[record.destination_port] = (current_time, record)

                if len(port_window) >= self._config.port_scan_min_distinct_ports:
                    evidence = tuple(
                        port_window[port][1] for port in sorted(port_window)
                    )
                    alerts.append(
                        DetectionAlert(
                            rule="tcp_port_scan",
                            source_ip=record.source_ip,
                            destination_ip=record.destination_ip,
                            start_timestamp=_timestamp_from_nanoseconds(
                                min(time for time, _ in port_window.values())
                            ),
                            end_timestamp=timestamp,
                            window_seconds=self._config.port_scan_window_seconds,
                            observed_count=len(port_window),
                            observed_ports=tuple(sorted(port_window)),
                            evidence=evidence,
                        )
                    )
                    self._alerted_scans.add(key)
                    del self._port_scan_windows[key]

        if (
            record.protocol in {"tcp", "udp"}
            and record.source_port is not None
            and record.destination_port is not None
            and record.source_ip not in self._alerted_sources
        ):
            rate_window = self._rate_windows[record.source_ip]
            cutoff = (
                current_time
                - self._config.connection_rate_window_seconds
                * _NANOSECONDS_PER_SECOND
            )
            while rate_window and rate_window[0][0] < cutoff:
                rate_window.popleft()
            rate_window.append((current_time, record))

            if len(rate_window) >= self._config.connection_rate_min_records:
                evidence = tuple(packet for _, packet in rate_window)
                destinations = {packet.destination_ip for packet in evidence}
                alerts.append(
                    DetectionAlert(
                        rule="unusual_connection_rate",
                        source_ip=record.source_ip,
                        destination_ip=None,
                        start_timestamp=_timestamp_from_nanoseconds(rate_window[0][0]),
                        end_timestamp=timestamp,
                        window_seconds=self._config.connection_rate_window_seconds,
                        observed_count=len(evidence),
                        distinct_destination_count=len(destinations),
                        evidence=evidence,
                    )
                )
                self._alerted_sources.add(record.source_ip)
                del self._rate_windows[record.source_ip]

        return tuple(alerts)

    def detect(self, records: Iterable[PacketRecord]) -> Iterator[DetectionAlert]:
        """Yield one alert per matching source/target or source in a capture."""
        self._reset()
        for record in records:
            yield from self.observe(record)


def _is_tcp_syn(record: PacketRecord) -> bool:
    return (
        record.protocol == "tcp"
        and record.tcp_flags is not None
        and record.tcp_flags & _SYN != 0
        and record.tcp_flags & _ACK == 0
    )


def _timestamp_nanoseconds(timestamp: CaptureTimestamp) -> int:
    return timestamp.seconds * _NANOSECONDS_PER_SECOND + timestamp.nanoseconds


def _timestamp_from_nanoseconds(value: int) -> CaptureTimestamp:
    seconds, nanoseconds = divmod(value, _NANOSECONDS_PER_SECOND)
    return CaptureTimestamp(seconds=seconds, nanoseconds=nanoseconds)
