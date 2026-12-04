from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from ipaddress import IPv4Network, IPv6Network, ip_address
from threading import Lock

from .detections import DetectionAlert, DetectionConfig, DetectionEngine
from .models import CaptureTimestamp, PacketRecord
from .rules import CaptureRule, CaptureRuleEngine, RuleAlert
from .signatures import (
    SignatureAlert,
    SignatureAlertLimitError,
    SignatureRule,
    SignatureRuleEngine,
)

MAX_LIVE_ALERT_HISTORY = 100
_NANOSECONDS_PER_SECOND = 1_000_000_000
_MAX_TSHARK_LINE_LENGTH = 16_384
TSHARK_OUTPUT_FIELDS = (
    "frame.time_epoch",
    "ip.src",
    "ipv6.src",
    "ip.dst",
    "ipv6.dst",
    "tcp.srcport",
    "udp.srcport",
    "tcp.dstport",
    "udp.dstport",
    "ip.proto",
    "ipv6.nxt",
    "tcp.flags",
    "icmp.type",
    "icmpv6.type",
    "igmp.type",
    "tcp.payload",
    "http.request.uri",
)


@dataclass(frozen=True, slots=True)
class LiveAlertSnapshot:
    processed_records: int
    total_alert_count: int
    alerts: tuple[DetectionAlert | RuleAlert | SignatureAlert, ...]
    warnings: tuple[str, ...]


class LiveAlertProcessor:
    def __init__(
        self,
        *,
        rules: Iterable[CaptureRule] = (),
        signature_rules: Iterable[SignatureRule] = (),
        home_networks: Iterable[IPv4Network | IPv6Network] | None = None,
        config: DetectionConfig | None = None,
        max_records: int,
    ) -> None:
        if type(max_records) is not int or max_records <= 0:
            raise ValueError("max_records must be a positive integer")
        self._max_records = max_records
        self._processed_records = 0
        self._record_limit_reached = False
        self._signature_limit_reached = False
        self._detector = DetectionEngine(config)
        self._rule_engine = CaptureRuleEngine(rules, retain_alerts=False)
        self._signature_engine = SignatureRuleEngine(
            signature_rules,
            home_networks,
            retain_alerts=False,
        )
        self._alerts: deque[DetectionAlert | RuleAlert | SignatureAlert] = deque(
            maxlen=MAX_LIVE_ALERT_HISTORY
        )
        self._total_alert_count = 0
        self._lock = Lock()

    @property
    def is_active(self) -> bool:
        with self._lock:
            return not self._record_limit_reached

    def observe(self, record: PacketRecord) -> None:
        with self._lock:
            if self._processed_records >= self._max_records:
                self._record_limit_reached = True
                return

            self._processed_records += 1
            alerts: list[DetectionAlert | RuleAlert | SignatureAlert] = list(
                self._detector.observe(record)
            )
            alerts.extend(self._rule_engine.observe(record))
            if not self._signature_limit_reached:
                try:
                    alerts.extend(self._signature_engine.observe(record))
                except SignatureAlertLimitError:
                    self._signature_limit_reached = True

            self._alerts.extend(alerts)
            self._total_alert_count += len(alerts)

    def snapshot(self) -> LiveAlertSnapshot:
        with self._lock:
            warnings = []
            if self._record_limit_reached:
                warnings.append(
                    f"Live alert analysis reached its {self._max_records:,}-packet "
                    "limit; capture continues and final analysis runs after stop."
                )
            if self._signature_limit_reached:
                warnings.append(
                    "Live signature alert limit reached; other live detections "
                    "remain active."
                )
            return LiveAlertSnapshot(
                processed_records=self._processed_records,
                total_alert_count=self._total_alert_count,
                alerts=tuple(self._alerts),
                warnings=tuple(warnings),
            )


def parse_tshark_record(line: str) -> PacketRecord | None:
    if len(line) > _MAX_TSHARK_LINE_LENGTH:
        raise ValueError("TShark packet output exceeded the line-size limit")
    fields = line.rstrip("\r\n").split("\t")
    if len(fields) != len(TSHARK_OUTPUT_FIELDS):
        raise ValueError(
            f"TShark emitted {len(fields)} fields; expected "
            f"{len(TSHARK_OUTPUT_FIELDS)}"
        )

    source_text = fields[1] or fields[2]
    destination_text = fields[3] or fields[4]
    if not source_text and not destination_text:
        return None
    if not source_text or not destination_text:
        raise ValueError("TShark emitted an incomplete IP packet record")

    timestamp = _parse_timestamp(fields[0])
    source_ip = ip_address(source_text)
    destination_ip = ip_address(destination_text)
    if source_ip.version != destination_ip.version:
        raise ValueError("TShark emitted mixed IP address families")
    tcp_source, tcp_destination = fields[5], fields[7]
    udp_source, udp_destination = fields[6], fields[8]
    if tcp_source or tcp_destination:
        source_port, destination_port = _parse_ports(tcp_source, tcp_destination)
        protocol, protocol_number = "tcp", 6
        tcp_flags = _parse_integer(fields[11], "TCP flags")
        http_uri = _parse_tshark_http_uri(fields[16]) or _parse_http_uri(fields[15])
    elif udp_source or udp_destination:
        source_port, destination_port = _parse_ports(udp_source, udp_destination)
        protocol, protocol_number = "udp", 17
        tcp_flags = None
        http_uri = None
    elif fields[12]:
        protocol, protocol_number = "icmp", 1
        source_port = destination_port = tcp_flags = None
        http_uri = None
    elif fields[13]:
        protocol, protocol_number = "icmpv6", 58
        source_port = destination_port = tcp_flags = None
        http_uri = None
    elif fields[14]:
        protocol, protocol_number = "igmp", 2
        source_port = destination_port = tcp_flags = None
        http_uri = None
    else:
        protocol_number = _parse_integer(fields[9] or fields[10], "IP protocol")
        protocol = f"ip-{protocol_number}"
        source_port = destination_port = tcp_flags = None
        http_uri = None

    return PacketRecord(
        timestamp=timestamp,
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_port=source_port,
        destination_port=destination_port,
        protocol=protocol,
        protocol_number=protocol_number,
        tcp_flags=tcp_flags,
        http_uri=http_uri,
    )


def _parse_timestamp(value: str) -> CaptureTimestamp:
    if not value or len(value) > 32:
        raise ValueError("TShark emitted an invalid packet timestamp")
    try:
        total_nanoseconds = int(Decimal(value) * _NANOSECONDS_PER_SECOND)
    except (InvalidOperation, OverflowError, ValueError) as error:
        raise ValueError("TShark emitted an invalid packet timestamp") from error
    seconds, nanoseconds = divmod(total_nanoseconds, _NANOSECONDS_PER_SECOND)
    if not -(2**63) <= seconds <= 2**63 - 1:
        raise ValueError("TShark packet timestamp is out of range")
    return CaptureTimestamp(seconds=seconds, nanoseconds=nanoseconds)


def _parse_integer(value: str, label: str) -> int:
    try:
        return int(value, 16 if value.lower().startswith("0x") else 10)
    except ValueError as error:
        raise ValueError(f"TShark emitted invalid {label}") from error


def _parse_ports(source: str, destination: str) -> tuple[int, int]:
    if not source or not destination:
        raise ValueError("TShark emitted an incomplete transport port pair")
    source_port = _parse_integer(source, "source port")
    destination_port = _parse_integer(destination, "destination port")
    if not 0 <= source_port <= 65_535 or not 0 <= destination_port <= 65_535:
        raise ValueError("TShark emitted an out-of-range transport port")
    return source_port, destination_port


def _parse_http_uri(payload_hex: str) -> str | None:
    if not payload_hex:
        return None
    try:
        payload = bytes.fromhex(payload_hex)
    except ValueError as error:
        raise ValueError("TShark emitted invalid TCP payload bytes") from error
    line_end = payload[:8 * 1024].find(b"\n")
    if line_end < 0:
        return None
    request_line = payload[:line_end].removesuffix(b"\r")
    try:
        parts = request_line.decode("ascii").split()
    except UnicodeDecodeError:
        return None
    if len(parts) != 3:
        return None
    method, uri, version = parts
    valid_token = all(
        byte < 128
        and (chr(byte).isalnum() or byte in b"!#$%&'*+-.^_`|~")
        for byte in method.encode("ascii")
    )
    if (
        not valid_token
        or version not in {"HTTP/1.0", "HTTP/1.1"}
        or len(uri) > 4_096
        or not uri.isascii()
        or any(not character.isprintable() or character.isspace() for character in uri)
    ):
        return None
    return uri


def _parse_tshark_http_uri(value: str) -> str | None:
    if not value:
        return None
    if (
        len(value) > 4_096
        or not value.isascii()
        or any(not character.isprintable() or character.isspace() for character in value)
    ):
        raise ValueError("TShark emitted an invalid HTTP request URI")
    return value
