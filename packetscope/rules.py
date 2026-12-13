import json
import re
from collections import defaultdict, deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address

from .models import CaptureTimestamp, IpAddress, PacketRecord


MAX_CUSTOM_RULES = 100
MAX_RULE_FILE_SIZE_BYTES = 64 * 1024
_MAX_RULE_NAME_LENGTH = 80
_MAX_WINDOW_SECONDS = 86_400
_MAX_MATCHES = 100_000
_PROTOCOL_PATTERN = re.compile(r"(?:tcp|udp|icmp|icmpv6|igmp|ip-(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5]))")
_ALLOWED_FIELDS = {
    "name",
    "protocol",
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "window_seconds",
    "min_matches",
}
_NANOSECONDS_PER_SECOND = 1_000_000_000


class RuleValidationError(ValueError):
    """A custom rule is invalid or exceeds an input limit."""


@dataclass(frozen=True, slots=True)
class CaptureRule:
    name: str
    protocol: str | None = None
    source_ip: IpAddress | None = None
    destination_ip: IpAddress | None = None
    source_port: int | None = None
    destination_port: int | None = None
    window_seconds: int = 60
    min_matches: int = 1

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise RuleValidationError("rule name must not be empty")
        if len(self.name.strip()) > _MAX_RULE_NAME_LENGTH:
            raise RuleValidationError(
                f"rule name must be at most {_MAX_RULE_NAME_LENGTH} characters"
            )
        object.__setattr__(self, "name", self.name.strip())
        if self.protocol is not None and (
            not isinstance(self.protocol, str)
            or _PROTOCOL_PATTERN.fullmatch(self.protocol) is None
        ):
            raise RuleValidationError("protocol is not supported")
        if self.source_ip is not None and not isinstance(
            self.source_ip, (IPv4Address, IPv6Address)
        ):
            raise RuleValidationError("source_ip must be a valid IP address or null")
        if self.destination_ip is not None and not isinstance(
            self.destination_ip, (IPv4Address, IPv6Address)
        ):
            raise RuleValidationError(
                "destination_ip must be a valid IP address or null"
            )
        for field_name in ("source_port", "destination_port"):
            port = getattr(self, field_name)
            if port is not None and (
                type(port) is not int or not 0 <= port <= 65_535
            ):
                raise RuleValidationError(f"{field_name} must be between 0 and 65535")
        if (
            type(self.window_seconds) is not int
            or not 1 <= self.window_seconds <= _MAX_WINDOW_SECONDS
        ):
            raise RuleValidationError(
                f"window_seconds must be between 1 and {_MAX_WINDOW_SECONDS}"
            )
        if (
            type(self.min_matches) is not int
            or not 1 <= self.min_matches <= _MAX_MATCHES
        ):
            raise RuleValidationError(
                f"min_matches must be between 1 and {_MAX_MATCHES}"
            )

    @classmethod
    def from_json_value(cls, payload: object) -> "CaptureRule":
        if not isinstance(payload, Mapping):
            raise RuleValidationError("each rule must be a JSON object")
        if not all(isinstance(field_name, str) for field_name in payload):
            raise RuleValidationError("rule field names must be strings")
        unknown_fields = set(payload) - _ALLOWED_FIELDS
        if unknown_fields:
            raise RuleValidationError(
                f"unknown rule field(s): {', '.join(sorted(unknown_fields))}"
            )
        if "name" not in payload:
            raise RuleValidationError("rule is missing required field: name")

        protocol = payload.get("protocol")
        if protocol is not None and isinstance(protocol, str):
            protocol = protocol.lower()
        return cls(
            name=payload["name"],
            protocol=protocol,
            source_ip=_optional_ip(payload, "source_ip"),
            destination_ip=_optional_ip(payload, "destination_ip"),
            source_port=_optional_integer(payload, "source_port", 0, 65_535),
            destination_port=_optional_integer(payload, "destination_port", 0, 65_535),
            window_seconds=_integer(
                payload,
                "window_seconds",
                default=60,
                minimum=1,
                maximum=_MAX_WINDOW_SECONDS,
            ),
            min_matches=_integer(
                payload,
                "min_matches",
                default=1,
                minimum=1,
                maximum=_MAX_MATCHES,
            ),
        )

    def to_json_value(self) -> dict[str, str | int | None]:
        return {
            "name": self.name,
            "protocol": self.protocol,
            "source_ip": str(self.source_ip) if self.source_ip is not None else None,
            "destination_ip": (
                str(self.destination_ip) if self.destination_ip is not None else None
            ),
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "window_seconds": self.window_seconds,
            "min_matches": self.min_matches,
        }


@dataclass(frozen=True, slots=True)
class RuleAlert:
    rule_name: str
    source_ip: IpAddress
    destination_ip: IpAddress | None
    start_timestamp: CaptureTimestamp
    end_timestamp: CaptureTimestamp
    window_seconds: int
    observed_count: int
    evidence: tuple[PacketRecord, ...]


class CaptureRuleEngine:
    def __init__(
        self,
        rules: Iterable[CaptureRule] = (),
        *,
        retain_alerts: bool = True,
    ) -> None:
        self._rules = tuple(rules)
        self._retain_alerts = retain_alerts
        validate_unique_rule_names(self._rules)
        self._windows: dict[
            tuple[int, IpAddress], deque[tuple[int, PacketRecord]]
        ] = defaultdict(deque)
        self._fired: set[tuple[int, IpAddress]] = set()
        self._alerts: list[RuleAlert] = []

    @property
    def alerts(self) -> tuple[RuleAlert, ...]:
        return tuple(self._alerts)

    def observe(self, record: PacketRecord) -> tuple[RuleAlert, ...]:
        if record.timestamp is None:
            return ()
        current_time = _timestamp_nanoseconds(record.timestamp)
        alerts: list[RuleAlert] = []
        for rule_index, rule in enumerate(self._rules):
            if not _matches(rule, record):
                continue
            key = (rule_index, record.source_ip)
            if key in self._fired:
                continue

            window = self._windows[key]
            cutoff = current_time - rule.window_seconds * _NANOSECONDS_PER_SECOND
            while window and window[0][0] < cutoff:
                window.popleft()
            window.append((current_time, record))
            if len(window) < rule.min_matches:
                continue

            evidence = tuple(packet for _, packet in window)
            destinations = {packet.destination_ip for packet in evidence}
            alert = RuleAlert(
                rule_name=rule.name,
                source_ip=record.source_ip,
                destination_ip=(
                    next(iter(destinations)) if len(destinations) == 1 else None
                ),
                start_timestamp=_timestamp_from_nanoseconds(window[0][0]),
                end_timestamp=record.timestamp,
                window_seconds=rule.window_seconds,
                observed_count=len(evidence),
                evidence=evidence,
            )
            if self._retain_alerts:
                self._alerts.append(alert)
            alerts.append(alert)
            self._fired.add(key)
            del self._windows[key]
        return tuple(alerts)


def load_rules_json(payload: bytes | str) -> tuple[CaptureRule, ...]:
    if isinstance(payload, bytes):
        if len(payload) > MAX_RULE_FILE_SIZE_BYTES:
            raise RuleValidationError(
                f"rule file exceeds {MAX_RULE_FILE_SIZE_BYTES} bytes"
            )
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError as error:
            raise RuleValidationError("rule file must use UTF-8 encoding") from error
    elif isinstance(payload, str):
        if len(payload.encode("utf-8")) > MAX_RULE_FILE_SIZE_BYTES:
            raise RuleValidationError(
                f"rule file exceeds {MAX_RULE_FILE_SIZE_BYTES} bytes"
            )
        text = payload
    else:
        raise RuleValidationError("rule file must contain JSON text")

    try:
        values = json.loads(text)
    except json.JSONDecodeError as error:
        raise RuleValidationError(f"invalid rule JSON: {error.msg}") from error
    if not isinstance(values, list):
        raise RuleValidationError("rule file must contain a JSON array")
    if len(values) > MAX_CUSTOM_RULES:
        raise RuleValidationError(
            f"rule file may contain at most {MAX_CUSTOM_RULES} rules"
        )
    rules = tuple(CaptureRule.from_json_value(value) for value in values)
    validate_unique_rule_names(rules)
    return rules


def dump_rules_json(rules: Iterable[CaptureRule]) -> str:
    rule_set = tuple(rules)
    if len(rule_set) > MAX_CUSTOM_RULES:
        raise RuleValidationError(
            f"at most {MAX_CUSTOM_RULES} rules can be exported"
        )
    validate_unique_rule_names(rule_set)
    return json.dumps(
        [rule.to_json_value() for rule in rule_set],
        indent=2,
        ensure_ascii=True,
    )


def validate_unique_rule_names(rules: Iterable[CaptureRule]) -> None:
    names: set[str] = set()
    for rule in rules:
        normalized_name = rule.name.casefold()
        if normalized_name in names:
            raise RuleValidationError("rule names must be unique")
        names.add(normalized_name)


def _matches(rule: CaptureRule, record: PacketRecord) -> bool:
    return (
        (rule.protocol is None or rule.protocol == record.protocol)
        and (rule.source_ip is None or rule.source_ip == record.source_ip)
        and (
            rule.destination_ip is None
            or rule.destination_ip == record.destination_ip
        )
        and (rule.source_port is None or rule.source_port == record.source_port)
        and (
            rule.destination_port is None
            or rule.destination_port == record.destination_port
        )
    )


def _optional_ip(
    payload: Mapping[str, object], field_name: str
) -> IpAddress | None:
    value = payload.get(field_name)
    if value is None:
        return None
    if not isinstance(value, str):
        raise RuleValidationError(f"{field_name} must be an IP address string or null")
    try:
        return ip_address(value)
    except ValueError as error:
        raise RuleValidationError(f"{field_name} must be a valid IP address") from error


def _optional_integer(
    payload: Mapping[str, object], field_name: str, minimum: int, maximum: int
) -> int | None:
    if field_name not in payload or payload[field_name] is None:
        return None
    return _integer(payload, field_name, default=None, minimum=minimum, maximum=maximum)


def _integer(
    payload: Mapping[str, object],
    field_name: str,
    *,
    default: int | None,
    minimum: int,
    maximum: int,
) -> int:
    if field_name not in payload:
        if default is not None:
            return default
        raise RuleValidationError(f"missing required field: {field_name}")
    value = payload[field_name]
    if type(value) is not int or not minimum <= value <= maximum:
        raise RuleValidationError(
            f"{field_name} must be an integer between {minimum} and {maximum}"
        )
    return value


def _timestamp_nanoseconds(timestamp: CaptureTimestamp) -> int:
    return timestamp.seconds * _NANOSECONDS_PER_SECOND + timestamp.nanoseconds


def _timestamp_from_nanoseconds(value: int) -> CaptureTimestamp:
    seconds, nanoseconds = divmod(value, _NANOSECONDS_PER_SECOND)
    return CaptureTimestamp(seconds=seconds, nanoseconds=nanoseconds)
