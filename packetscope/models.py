from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address


IpAddress = IPv4Address | IPv6Address


@dataclass(frozen=True, slots=True)
class CaptureTimestamp:
    seconds: int
    nanoseconds: int


@dataclass(frozen=True, slots=True)
class PacketRecord:
    timestamp: CaptureTimestamp | None
    source_ip: IpAddress
    destination_ip: IpAddress
    source_port: int | None
    destination_port: int | None
    protocol: str
    protocol_number: int
    tcp_flags: int | None
    http_uri: str | None = None

    @classmethod
    def from_json_value(cls, payload: object) -> "PacketRecord":
        if not isinstance(payload, Mapping):
            raise ValueError("record must be a JSON object")

        timestamp_value = _required_value(payload, "timestamp")
        timestamp = None
        if timestamp_value is not None:
            if not isinstance(timestamp_value, Mapping):
                raise ValueError("timestamp must be an object or null")
            timestamp = CaptureTimestamp(
                seconds=_integer(
                    timestamp_value, "seconds", minimum=-(2**63), maximum=2**63 - 1
                ),
                nanoseconds=_integer(
                    timestamp_value, "nanoseconds", minimum=0, maximum=999_999_999
                ),
            )

        source_ip = _ip_address(payload, "source_ip")
        destination_ip = _ip_address(payload, "destination_ip")
        source_port = _optional_integer(payload, "source_port", 0, 65_535)
        destination_port = _optional_integer(payload, "destination_port", 0, 65_535)
        protocol = _required_value(payload, "protocol")
        if not isinstance(protocol, str) or not protocol:
            raise ValueError("protocol must be a non-empty string")

        protocol_number = _integer(payload, "protocol_number", 0, 255)
        tcp_flags = _optional_integer(payload, "tcp_flags", 0, 0x1FF)
        http_uri = payload.get("http_uri")
        if http_uri is not None and (
            not isinstance(http_uri, str) or len(http_uri) > 4_096
        ):
            raise ValueError(
                "http_uri must be a string of at most 4096 characters or null"
            )

        if (source_port is None) != (destination_port is None):
            raise ValueError("source_port and destination_port must both be null or set")
        if (protocol == "tcp") != (tcp_flags is not None):
            raise ValueError("tcp_flags must be set only for TCP records")

        return cls(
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


def _required_value(payload: Mapping[str, object], key: str) -> object:
    if key not in payload:
        raise ValueError(f"missing required field: {key}")
    return payload[key]


def _integer(
    payload: Mapping[str, object], key: str, minimum: int, maximum: int
) -> int:
    value = _required_value(payload, key)
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{key} must be an integer between {minimum} and {maximum}")
    return value


def _optional_integer(
    payload: Mapping[str, object], key: str, minimum: int, maximum: int
) -> int | None:
    value = _required_value(payload, key)
    if value is None:
        return None
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{key} must be null or an integer between {minimum} and {maximum}")
    return value


def _ip_address(payload: Mapping[str, object], key: str) -> IpAddress:
    value = _required_value(payload, key)
    if not isinstance(value, str):
        raise ValueError(f"{key} must be an IP address string")
    try:
        return ip_address(value)
    except ValueError as error:
        raise ValueError(f"{key} must be a valid IP address") from error
