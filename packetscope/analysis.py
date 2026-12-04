from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network

from .detections import DetectionAlert, DetectionConfig, DetectionEngine
from .models import IpAddress, PacketRecord
from .rules import CaptureRule, CaptureRuleEngine, RuleAlert
from .signatures import SignatureAlert, SignatureRule, SignatureRuleEngine


DEFAULT_SAMPLE_LIMIT = 100
DEFAULT_MAX_RECORDS = 1_000_000


class AnalysisLimitError(RuntimeError):
    """The capture exceeded a configured analysis resource limit."""


@dataclass(frozen=True, slots=True)
class CaptureAnalysis:
    record_count: int
    distinct_source_count: int
    distinct_destination_count: int
    protocol_counts: tuple[tuple[str, int], ...]
    top_sources: tuple[tuple[IpAddress, int], ...]
    top_destinations: tuple[tuple[IpAddress, int], ...]
    sample_records: tuple[PacketRecord, ...]
    alerts: tuple[DetectionAlert | RuleAlert | SignatureAlert, ...]


def analyze_records(
    records: Iterable[PacketRecord],
    config: DetectionConfig | None = None,
    *,
    rules: Iterable[CaptureRule] = (),
    signature_rules: Iterable[SignatureRule] = (),
    home_networks: Iterable[IPv4Network | IPv6Network] | None = None,
    sample_limit: int = DEFAULT_SAMPLE_LIMIT,
    max_records: int = DEFAULT_MAX_RECORDS,
) -> CaptureAnalysis:
    """Summarize packet records and run detections in a single pass."""
    if type(sample_limit) is not int or sample_limit < 0:
        raise ValueError("sample_limit must be a non-negative integer")
    if type(max_records) is not int or max_records <= 0:
        raise ValueError("max_records must be a positive integer")

    record_count = 0
    protocol_counts: Counter[str] = Counter()
    source_counts: Counter[IpAddress] = Counter()
    destination_counts: Counter[IpAddress] = Counter()
    sample_records: list[PacketRecord] = []
    rule_engine = CaptureRuleEngine(rules)
    signature_engine = SignatureRuleEngine(signature_rules, home_networks)

    def observe_records() -> Iterator[PacketRecord]:
        nonlocal record_count
        for record in records:
            if record_count >= max_records:
                raise AnalysisLimitError(
                    f"capture exceeds the {max_records:,}-record analysis limit"
                )
            record_count += 1
            protocol_counts[record.protocol] += 1
            source_counts[record.source_ip] += 1
            destination_counts[record.destination_ip] += 1
            if len(sample_records) < sample_limit:
                sample_records.append(record)
            rule_engine.observe(record)
            signature_engine.observe(record)
            yield record

    alerts = (
        *DetectionEngine(config).detect(observe_records()),
        *rule_engine.alerts,
        *signature_engine.alerts,
    )
    return CaptureAnalysis(
        record_count=record_count,
        distinct_source_count=len(source_counts),
        distinct_destination_count=len(destination_counts),
        protocol_counts=_top_counts(protocol_counts, len(protocol_counts)),
        top_sources=_top_counts(source_counts, 10),
        top_destinations=_top_counts(destination_counts, 10),
        sample_records=tuple(sample_records),
        alerts=alerts,
    )


def _top_counts[T](
    counts: Counter[T], limit: int
) -> tuple[tuple[T, int], ...]:
    return tuple(
        sorted(counts.items(), key=lambda item: (-item[1], str(item[0])))[:limit]
    )
