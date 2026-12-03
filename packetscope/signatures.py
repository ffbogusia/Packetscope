import json
from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, ip_network

from .models import CaptureTimestamp, IpAddress, PacketRecord


MAX_SIGNATURE_FILE_SIZE_BYTES = 64 * 1024
MAX_SIGNATURE_RULES = 100
MAX_SIGNATURE_ALERTS = 10_000
_MAX_SIGNATURE_LINE_LENGTH = 16 * 1024
_MAX_CONTENT_LENGTH = 1024
_MAX_THRESHOLD_SECONDS = 86_400
_MAX_THRESHOLD_COUNT = 100_000
_NANOSECONDS_PER_SECOND = 1_000_000_000
_DEFAULT_HOME_NETWORKS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
)
DEFAULT_HOME_NETWORKS_TEXT = ", ".join(_DEFAULT_HOME_NETWORKS)


class SignatureRuleError(ValueError):
    """A signature rule is invalid or uses an unsupported feature."""


class SignatureAlertLimitError(RuntimeError):
    """Signature matching exceeded the per-analysis alert limit."""


@dataclass(frozen=True, slots=True)
class SignatureThreshold:
    count: int
    seconds: int

    def __post_init__(self) -> None:
        if (
            type(self.count) is not int
            or not 1 <= self.count <= _MAX_THRESHOLD_COUNT
        ):
            raise SignatureRuleError(
                f"threshold count must be between 1 and {_MAX_THRESHOLD_COUNT}"
            )
        if (
            type(self.seconds) is not int
            or not 1 <= self.seconds <= _MAX_THRESHOLD_SECONDS
        ):
            raise SignatureRuleError(
                f"threshold seconds must be between 1 and {_MAX_THRESHOLD_SECONDS}"
            )


@dataclass(frozen=True, slots=True)
class SignatureRule:
    message: str
    sid: int
    revision: int
    source_scope: str
    destination_scope: str
    content: str
    nocase: bool
    http_uri: bool
    to_server: bool
    established: bool
    classtype: str | None = None
    references: tuple[str, ...] = ()
    metadata: tuple[str, ...] = ()
    threshold: SignatureThreshold | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.message, str) or not self.message.strip():
            raise SignatureRuleError("msg must not be empty")
        if len(self.message) > 512:
            raise SignatureRuleError("msg must be at most 512 characters")
        if type(self.sid) is not int or not 1 <= self.sid <= 2**31 - 1:
            raise SignatureRuleError("sid must be a positive integer")
        if type(self.revision) is not int or not 1 <= self.revision <= 2**31 - 1:
            raise SignatureRuleError("rev must be a positive integer")
        if self.source_scope not in {"any", "$home_net", "$external_net"}:
            raise SignatureRuleError("unsupported source network scope")
        if self.destination_scope not in {"any", "$home_net", "$external_net"}:
            raise SignatureRuleError("unsupported destination network scope")
        if not isinstance(self.content, str) or not self.content:
            raise SignatureRuleError("content must be a non-empty string")
        if len(self.content) > _MAX_CONTENT_LENGTH:
            raise SignatureRuleError(
                f"content must be at most {_MAX_CONTENT_LENGTH} characters"
            )
        if not self.http_uri:
            raise SignatureRuleError("HTTP signatures must select the http_uri buffer")
        if self.to_server and (
            self.source_scope != "$home_net"
            or self.destination_scope != "$external_net"
        ):
            raise SignatureRuleError(
                "flow to_server requires $HOME_NET -> $EXTERNAL_NET"
            )

    @classmethod
    def parse(cls, line: str) -> "SignatureRule":
        header, option_text = _split_rule(line)
        header_fields = header.split()
        if len(header_fields) != 7:
            raise SignatureRuleError(
                "expected: alert http <source> any -> <destination> any"
            )
        action, protocol, source_scope, source_port, direction, dest_scope, dest_port = (
            header_fields
        )
        if action.casefold() != "alert" or protocol.casefold() != "http":
            raise SignatureRuleError("only alert http rules are supported")
        if direction != "->":
            raise SignatureRuleError("only the -> rule direction is supported")
        if source_port.casefold() != "any" or dest_port.casefold() != "any":
            raise SignatureRuleError("only any source and destination ports are supported")
        source_scope = _validate_scope(source_scope)
        destination_scope = _validate_scope(dest_scope)

        options: dict[str, list[str | None]] = defaultdict(list)
        for option in _split_options(option_text):
            name, value = _parse_option(option)
            options[name].append(value)

        supported_options = {
            "msg",
            "sid",
            "rev",
            "content",
            "nocase",
            "http_uri",
            "flow",
            "classtype",
            "reference",
            "metadata",
            "threshold",
        }
        unsupported_options = set(options) - supported_options
        if unsupported_options:
            unsupported = ", ".join(sorted(unsupported_options))
            raise SignatureRuleError(f"unsupported option(s): {unsupported}")

        message = _single_option(options, "msg", required=True)
        content_text = _single_option(options, "content", required=True)
        assert message is not None and content_text is not None
        if not message.strip():
            raise SignatureRuleError("msg must not be empty")
        content = content_text
        if (
            not isinstance(content, str)
            or not content
            or len(content) > _MAX_CONTENT_LENGTH
        ):
            raise SignatureRuleError(
                f"content must be a non-empty string of at most {_MAX_CONTENT_LENGTH} characters"
            )
        if len(message) > 512:
            raise SignatureRuleError("msg must be at most 512 characters")

        sid = _integer_option(options, "sid", required=True, maximum=2**31 - 1)
        revision = _integer_option(options, "rev", required=False, maximum=2**31 - 1)
        if sid < 1 or revision < 1:
            raise SignatureRuleError("sid and rev must be positive integers")
        http_uri = "http_uri" in options
        if not http_uri:
            raise SignatureRuleError("content rules must select the http_uri buffer")
        if options["http_uri"] != [None]:
            raise SignatureRuleError("http_uri does not take a value")
        nocase = "nocase" in options
        if "nocase" in options and options["nocase"] != [None]:
            raise SignatureRuleError("nocase does not take a value")
        flow = _raw_single_option(options, "flow", required=False)
        flow_flags = _parse_flow(flow)
        if "to_server" in flow_flags and (
            source_scope != "$home_net" or destination_scope != "$external_net"
        ):
            raise SignatureRuleError(
                "flow to_server requires $HOME_NET -> $EXTERNAL_NET"
            )
        threshold_text = _raw_single_option(options, "threshold", required=False)

        return cls(
            message=message,
            sid=sid,
            revision=revision,
            source_scope=source_scope,
            destination_scope=destination_scope,
            content=content,
            nocase=nocase,
            http_uri=http_uri,
            to_server="to_server" in flow_flags,
            established="established" in flow_flags,
            classtype=_raw_single_option(options, "classtype", required=False),
            references=tuple(
                value for value in options.get("reference", []) if value is not None
            ),
            metadata=tuple(
                value for value in options.get("metadata", []) if value is not None
            ),
            threshold=(
                _parse_threshold(threshold_text) if threshold_text is not None else None
            ),
        )

    def to_json_value(self) -> dict[str, object]:
        source_network = (
            self.source_scope.upper()
            if self.source_scope.startswith("$")
            else self.source_scope
        )
        destination_network = (
            self.destination_scope.upper()
            if self.destination_scope.startswith("$")
            else self.destination_scope
        )
        return {
            "action": "alert",
            "protocol": "http",
            "source": {"network": source_network, "port": "any"},
            "direction": "->",
            "destination": {"network": destination_network, "port": "any"},
            "message": self.message,
            "sid": self.sid,
            "revision": self.revision,
            "content": self.content,
            "nocase": self.nocase,
            "http_uri": self.http_uri,
            "flow": {
                "to_server": self.to_server,
                "established": self.established,
            },
            "classtype": self.classtype,
            "references": list(self.references),
            "metadata": list(self.metadata),
            "threshold": (
                {"type": "limit", "track": "by_src", "count": self.threshold.count,
                 "seconds": self.threshold.seconds}
                if self.threshold is not None
                else None
            ),
        }


@dataclass(frozen=True, slots=True)
class SignatureAlert:
    rule: SignatureRule
    record: PacketRecord


class SignatureRuleEngine:
    def __init__(
        self,
        rules: Iterable[SignatureRule] = (),
        home_networks: Iterable[IPv4Network | IPv6Network] | None = None,
        *,
        retain_alerts: bool = True,
    ) -> None:
        self._rules = tuple(rules)
        self._retain_alerts = retain_alerts
        self._home_networks = tuple(
            home_networks
            if home_networks is not None
            else (ip_network(network) for network in _DEFAULT_HOME_NETWORKS)
        )
        self._recent_alerts: dict[
            tuple[int, IpAddress], deque[int]
        ] = defaultdict(deque)
        self._alerts: list[SignatureAlert] = []
        self._alert_count = 0

    @property
    def alerts(self) -> tuple[SignatureAlert, ...]:
        return tuple(self._alerts)

    def observe(self, record: PacketRecord) -> tuple[SignatureAlert, ...]:
        if record.http_uri is None:
            return ()
        alerts: list[SignatureAlert] = []
        for rule in self._rules:
            if not _matches(rule, record, self._home_networks):
                continue
            if not self._within_threshold(rule, record):
                continue
            if self._alert_count >= MAX_SIGNATURE_ALERTS:
                raise SignatureAlertLimitError(
                    f"signature matching exceeded the {MAX_SIGNATURE_ALERTS:,}-alert limit"
                )
            alert = SignatureAlert(rule=rule, record=record)
            if self._retain_alerts:
                self._alerts.append(alert)
            alerts.append(alert)
            self._alert_count += 1
        return tuple(alerts)

    def _within_threshold(self, rule: SignatureRule, record: PacketRecord) -> bool:
        if rule.threshold is None or record.timestamp is None:
            return rule.threshold is None
        current_time = _timestamp_nanoseconds(record.timestamp)
        key = (rule.sid, record.source_ip)
        recent = self._recent_alerts[key]
        cutoff = current_time - rule.threshold.seconds * _NANOSECONDS_PER_SECOND
        while recent and recent[0] <= cutoff:
            recent.popleft()
        if len(recent) >= rule.threshold.count:
            return False
        recent.append(current_time)
        return True


def parse_signature_rules(payload: bytes | str) -> tuple[SignatureRule, ...]:
    if isinstance(payload, bytes):
        if len(payload) > MAX_SIGNATURE_FILE_SIZE_BYTES:
            raise SignatureRuleError(
                f"rule file exceeds {MAX_SIGNATURE_FILE_SIZE_BYTES} bytes"
            )
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError as error:
            raise SignatureRuleError("rule file must use UTF-8 encoding") from error
    elif isinstance(payload, str):
        if len(payload.encode("utf-8")) > MAX_SIGNATURE_FILE_SIZE_BYTES:
            raise SignatureRuleError(
                f"rule file exceeds {MAX_SIGNATURE_FILE_SIZE_BYTES} bytes"
            )
        text = payload
    else:
        raise SignatureRuleError("rule file must contain text")

    rules: list[SignatureRule] = []
    seen_sids: set[int] = set()
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if len(line) > _MAX_SIGNATURE_LINE_LENGTH:
            raise SignatureRuleError(
                f"line {line_number}: rule exceeds {_MAX_SIGNATURE_LINE_LENGTH} characters"
            )
        try:
            rule = SignatureRule.parse(line)
        except SignatureRuleError as error:
            raise SignatureRuleError(f"line {line_number}: {error}") from error
        if rule.sid in seen_sids:
            raise SignatureRuleError(f"line {line_number}: duplicate sid {rule.sid}")
        seen_sids.add(rule.sid)
        rules.append(rule)
        if len(rules) > MAX_SIGNATURE_RULES:
            raise SignatureRuleError(
                f"rule file may contain at most {MAX_SIGNATURE_RULES} active rules"
            )
    return tuple(rules)


def signature_rules_jsonl(rules: Iterable[SignatureRule]) -> str:
    return "".join(
        json.dumps(rule.to_json_value(), ensure_ascii=True) + "\n" for rule in rules
    )


def signature_alerts_jsonl(alerts: Iterable[SignatureAlert]) -> str:
    records: list[str] = []
    for alert in alerts:
        record = alert.record
        timestamp = record.timestamp
        payload = {
            "event_type": "alert",
            "timestamp": (
                {
                    "seconds": timestamp.seconds,
                    "nanoseconds": timestamp.nanoseconds,
                }
                if timestamp is not None
                else None
            ),
            "sid": alert.rule.sid,
            "revision": alert.rule.revision,
            "signature": alert.rule.message,
            "classtype": alert.rule.classtype,
            "source_ip": str(record.source_ip),
            "source_port": record.source_port,
            "destination_ip": str(record.destination_ip),
            "destination_port": record.destination_port,
            "protocol": "http",
            "http_uri": record.http_uri,
        }
        records.append(json.dumps(payload, ensure_ascii=True))
    return "".join(f"{record}\n" for record in records)


def parse_home_networks(value: str) -> tuple[IPv4Network | IPv6Network, ...]:
    if not isinstance(value, str):
        raise SignatureRuleError("HOME_NET must be text containing CIDRs")
    entries = [entry.strip() for entry in value.split(",") if entry.strip()]
    if not entries:
        raise SignatureRuleError("HOME_NET must include at least one network")
    try:
        networks = tuple(ip_network(entry, strict=False) for entry in entries)
    except ValueError as error:
        raise SignatureRuleError(f"invalid HOME_NET network: {error}") from error
    if len(networks) > 100:
        raise SignatureRuleError("HOME_NET may contain at most 100 networks")
    return networks


def default_home_networks() -> tuple[IPv4Network | IPv6Network, ...]:
    return tuple(ip_network(network) for network in _DEFAULT_HOME_NETWORKS)


def _split_rule(line: str) -> tuple[str, str]:
    opening = line.find("(")
    if opening < 0:
        raise SignatureRuleError("missing rule options")
    quoted = False
    escaped = False
    depth = 1
    closing = -1
    for index in range(opening + 1, len(line)):
        character = line[index]
        if escaped:
            escaped = False
        elif quoted and character == "\\":
            escaped = True
        elif character == '"':
            quoted = not quoted
        elif not quoted and character == "(":
            depth += 1
        elif not quoted and character == ")":
            depth -= 1
            if depth == 0:
                closing = index
                break
    if quoted or closing < 0 or line[closing + 1 :].strip():
        raise SignatureRuleError("malformed rule options")
    return line[:opening].strip(), line[opening + 1 : closing]


def _split_options(text: str) -> tuple[str, ...]:
    options: list[str] = []
    start = 0
    quoted = False
    escaped = False
    for index, character in enumerate(text):
        if escaped:
            escaped = False
        elif quoted and character == "\\":
            escaped = True
        elif character == '"':
            quoted = not quoted
        elif character == ";" and not quoted:
            option = text[start:index].strip()
            if option:
                options.append(option)
            start = index + 1
    if quoted or escaped:
        raise SignatureRuleError("unterminated quoted option")
    trailing = text[start:].strip()
    if trailing:
        options.append(trailing)
    return tuple(options)


def _parse_option(option: str) -> tuple[str, str | None]:
    name, separator, value = option.partition(":")
    normalized_name = name.strip().casefold()
    if not normalized_name:
        raise SignatureRuleError("empty rule option")
    if not separator:
        return normalized_name, None
    return normalized_name, value.strip()


def _single_option(
    options: dict[str, list[str | None]], name: str, *, required: bool
) -> str | None:
    value = _raw_single_option(options, name, required=required)
    if value is None:
        return None
    if name in {"msg", "content"}:
        try:
            decoded = json.loads(value)
        except json.JSONDecodeError as error:
            raise SignatureRuleError(f"{name} must be a quoted string") from error
        if not isinstance(decoded, str):
            raise SignatureRuleError(f"{name} must be a quoted string")
        return decoded
    return value


def _raw_single_option(
    options: dict[str, list[str | None]], name: str, *, required: bool
) -> str | None:
    values = options.get(name, [])
    if len(values) > 1:
        raise SignatureRuleError(f"{name} may appear only once")
    if not values:
        if required:
            raise SignatureRuleError(f"missing required option: {name}")
        return None
    value = values[0]
    if value is None:
        raise SignatureRuleError(f"{name} requires a value")
    return value


def _integer_option(
    options: dict[str, list[str | None]],
    name: str,
    *,
    required: bool,
    maximum: int,
) -> int:
    value = _single_option(options, name, required=required)
    if value is None:
        return 1
    if not value.isascii() or not value.isdecimal():
        raise SignatureRuleError(f"{name} must be a positive integer")
    number = int(value)
    if not 1 <= number <= maximum:
        raise SignatureRuleError(f"{name} must be between 1 and {maximum}")
    return number


def _validate_scope(value: str) -> str:
    scope = value.upper()
    if scope not in {"ANY", "$HOME_NET", "$EXTERNAL_NET"}:
        raise SignatureRuleError(
            "source/destination must be any, $HOME_NET, or $EXTERNAL_NET"
        )
    return scope.lower()


def _parse_flow(value: str | None) -> frozenset[str]:
    if value is None:
        return frozenset()
    flags = frozenset(part.strip().casefold() for part in value.split(","))
    if not flags <= {"to_server", "established"}:
        raise SignatureRuleError(
            "flow supports only to_server and established"
        )
    return flags


def _parse_threshold(value: str) -> SignatureThreshold:
    fields: dict[str, str] = {}
    for entry in value.split(","):
        parts = entry.strip().split()
        if len(parts) != 2 or parts[0].casefold() in fields:
            raise SignatureRuleError("invalid threshold option")
        fields[parts[0].casefold()] = parts[1]
    if (
        fields.get("type", "").casefold() != "limit"
        or fields.get("track", "").casefold() != "by_src"
    ):
        raise SignatureRuleError("threshold supports type limit, track by_src only")
    try:
        count = int(fields["count"])
        seconds = int(fields["seconds"])
    except (KeyError, ValueError) as error:
        raise SignatureRuleError("threshold requires count and seconds") from error
    if not 1 <= count <= _MAX_THRESHOLD_COUNT:
        raise SignatureRuleError(
            f"threshold count must be between 1 and {_MAX_THRESHOLD_COUNT}"
        )
    if not 1 <= seconds <= _MAX_THRESHOLD_SECONDS:
        raise SignatureRuleError(
            f"threshold seconds must be between 1 and {_MAX_THRESHOLD_SECONDS}"
        )
    if set(fields) != {"type", "track", "count", "seconds"}:
        raise SignatureRuleError("threshold has unsupported fields")
    return SignatureThreshold(count=count, seconds=seconds)


def _matches(
    rule: SignatureRule,
    record: PacketRecord,
    home_networks: tuple[IPv4Network | IPv6Network, ...],
) -> bool:
    if record.protocol != "tcp" or record.http_uri is None:
        return False
    if not _matches_scope(rule.source_scope, record.source_ip, home_networks):
        return False
    if not _matches_scope(
        rule.destination_scope, record.destination_ip, home_networks
    ):
        return False
    flags = record.tcp_flags or 0
    if rule.established and (flags & 0x10 == 0 or flags & 0x02 != 0):
        return False
    uri = record.http_uri
    content = rule.content
    if rule.nocase:
        uri, content = uri.casefold(), content.casefold()
    return content in uri


def _matches_scope(
    scope: str,
    address: IpAddress,
    home_networks: tuple[IPv4Network | IPv6Network, ...],
) -> bool:
    if scope == "any":
        return True
    is_home = any(
        address.version == network.version and address in network
        for network in home_networks
    )
    return is_home if scope == "$home_net" else not is_home


def _timestamp_nanoseconds(timestamp: CaptureTimestamp) -> int:
    return timestamp.seconds * _NANOSECONDS_PER_SECOND + timestamp.nanoseconds
