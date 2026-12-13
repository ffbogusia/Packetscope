import os
import sysconfig
import tempfile
from ipaddress import ip_address
from pathlib import Path

import streamlit as st

from .analysis import (
    DEFAULT_MAX_RECORDS,
    AnalysisLimitError,
    CaptureAnalysis,
    analyze_records,
)
from .detections import DetectionAlert, DetectionConfig, DetectionRule
from .models import CaptureTimestamp, IpAddress, PacketRecord
from .parser import ParserError, RustPcapParser
from .rules import (
    MAX_RULE_FILE_SIZE_BYTES,
    MAX_CUSTOM_RULES,
    CaptureRule,
    RuleAlert,
    RuleValidationError,
    dump_rules_json,
    load_rules_json,
)
from .signatures import (
    DEFAULT_HOME_NETWORKS_TEXT,
    SignatureAlert,
    SignatureAlertLimitError,
    SignatureRuleError,
    parse_home_networks,
    parse_signature_rules,
    signature_alerts_jsonl,
    signature_rules_jsonl,
)


MAX_CAPTURE_BYTES = 100 * 1024 * 1024
MAX_EVIDENCE_ROWS = 100
_RULE_LABELS: dict[DetectionRule, str] = {
    "tcp_port_scan": "Possible TCP port scan",
    "unusual_connection_rate": "Unusual connection rate",
}


def main() -> None:
    st.set_page_config(page_title="PacketScope", layout="wide")
    st.title("PacketScope")
    st.caption(
        "Offline PCAP/PCAPNG analysis. Captures are processed by this local "
        "application; no live traffic is collected."
    )
    capture_rules = render_rule_manager()
    signature_rules = tuple(st.session_state.get("signature_rules", ()))
    home_network_text = st.session_state.get(
        "home-networks-input", DEFAULT_HOME_NETWORKS_TEXT
    )
    try:
        home_networks = parse_home_networks(home_network_text)
    except SignatureRuleError as error:
        home_networks = None
        st.sidebar.error(f"Invalid HOME_NET: {error}")

    with st.form("capture-analysis"):
        uploaded_file = st.file_uploader(
            "Choose a PCAP or PCAPNG file",
            type=["pcap", "pcapng"],
            help="Only analyze captures you are authorized to inspect.",
        )
        st.subheader("Detection thresholds")
        st.caption(
            "Defaults are provisional heuristics. Alerts need analyst review and "
            "do not confirm malicious activity."
        )
        columns = st.columns(4)
        port_scan_ports = columns[0].number_input(
            "Distinct TCP ports",
            min_value=1,
            max_value=65_536,
            value=20,
            help="Minimum SYN destination ports for a possible scan.",
        )
        port_scan_window = columns[1].number_input(
            "Port scan window (seconds)",
            min_value=1,
            max_value=86_400,
            value=60,
        )
        rate_records = columns[2].number_input(
            "Connection-rate records",
            min_value=1,
            max_value=100_000,
            value=100,
            help="TCP/UDP packet records, not deduplicated flows.",
        )
        rate_window = columns[3].number_input(
            "Connection-rate window (seconds)",
            min_value=1,
            max_value=86_400,
            value=10,
        )
        submitted = st.form_submit_button("Analyze capture", type="primary")

    if submitted:
        st.session_state.pop("capture_analysis", None)
        st.session_state.pop("capture_name", None)
        if home_networks is None:
            st.error("Correct the HOME_NET CIDRs before analyzing a capture.")
        elif uploaded_file is None:
            st.error("Choose a capture file before starting analysis.")
        elif uploaded_file.size > MAX_CAPTURE_BYTES:
            st.error(
                f"Capture is larger than the {MAX_CAPTURE_BYTES // (1024 * 1024)} MiB "
                "upload limit."
            )
        else:
            executable = resolve_parser_executable()
            if not executable.is_file():
                st.error(
                    "The Rust parser executable was not found. Build it with "
                    "`cargo build --release --manifest-path "
                    "rust/packetscope-parser/Cargo.toml` or set "
                    "`PACKETSCOPE_PARSER` to its path."
                )
            else:
                config = DetectionConfig(
                    port_scan_window_seconds=int(port_scan_window),
                    port_scan_min_distinct_ports=int(port_scan_ports),
                    connection_rate_window_seconds=int(rate_window),
                    connection_rate_min_records=int(rate_records),
                )
                try:
                    with st.spinner("Parsing and analyzing capture..."):
                        with tempfile.TemporaryDirectory(
                            prefix="packetscope-"
                        ) as temporary_directory:
                            suffix = Path(uploaded_file.name).suffix.lower()
                            capture_path = (
                                Path(temporary_directory) / f"capture{suffix}"
                            )
                            capture_path.write_bytes(uploaded_file.getvalue())
                            analysis = analyze_records(
                                RustPcapParser(executable).iter_records(capture_path),
                                config,
                                rules=capture_rules,
                                signature_rules=signature_rules,
                                home_networks=home_networks,
                                max_records=DEFAULT_MAX_RECORDS,
                            )
                    st.session_state["capture_analysis"] = analysis
                    st.session_state["capture_name"] = uploaded_file.name
                except (
                    AnalysisLimitError,
                    OSError,
                    ParserError,
                    SignatureAlertLimitError,
                    ValueError,
                ) as error:
                    st.error(f"Analysis failed: {error}")

    analysis = st.session_state.get("capture_analysis")
    if isinstance(analysis, CaptureAnalysis):
        render_analysis(st.session_state.get("capture_name", "Capture"), analysis)


def render_rule_manager() -> tuple[CaptureRule, ...]:
    if "capture_rules" not in st.session_state:
        st.session_state["capture_rules"] = ()
    if "signature_rules" not in st.session_state:
        st.session_state["signature_rules"] = ()

    with st.sidebar:
        st.header("Custom PCAP rules")
        st.caption(
            "Suricata-style HTTP signatures are supported for cleartext HTTP/1 "
            "requests, including requests split across TCP segments. HTTPS and "
            "HTTP/2 are not supported."
        )
        with st.form("import-suricata-rules"):
            signature_file = st.file_uploader(
                "Upload Suricata rules",
                type=["rules", "txt"],
                key="suricata-rule-file",
            )
            signature_import_submitted = st.form_submit_button("Import signatures")

        if signature_import_submitted:
            if signature_file is None:
                st.error("Choose a .rules or .txt file to import.")
            elif signature_file.size > MAX_RULE_FILE_SIZE_BYTES:
                st.error(
                    f"Rule files are limited to {MAX_RULE_FILE_SIZE_BYTES} bytes."
                )
            else:
                try:
                    imported_signatures = parse_signature_rules(
                        signature_file.getvalue()
                    )
                    st.session_state["signature_rules"] = imported_signatures
                    if imported_signatures:
                        st.success(
                            f"Imported {len(imported_signatures)} active signature(s)."
                        )
                    else:
                        st.warning(
                            "No active signatures found. Lines beginning with #, "
                            "including #alert, are comments and remain disabled."
                        )
                except SignatureRuleError as error:
                    st.error(f"Could not import signatures: {error}")

        with st.expander("Write or paste a Suricata-style rule"):
            with st.form("create-suricata-rule"):
                signature_text = st.text_area(
                    "Rule",
                    placeholder=(
                        'alert http $HOME_NET any -> $EXTERNAL_NET any '
                        '(msg:"Example"; content:"/path"; nocase; http_uri; '
                        "sid:1000001; rev:1;)"
                    ),
                    max_chars=16_384,
                    key="new-signature-text",
                )
                signature_create_submitted = st.form_submit_button("Add signature")

        if signature_create_submitted:
            try:
                new_signatures = parse_signature_rules(signature_text)
                if not new_signatures:
                    raise SignatureRuleError(
                        "enter an active rule; lines beginning with # are comments"
                    )
                current_signatures = tuple(st.session_state["signature_rules"])
                existing_sids = {rule.sid for rule in current_signatures}
                duplicate_sids = existing_sids.intersection(
                    rule.sid for rule in new_signatures
                )
                if duplicate_sids:
                    raise SignatureRuleError(
                        f"SID {min(duplicate_sids)} is already loaded"
                    )
                if len(current_signatures) + len(new_signatures) > MAX_CUSTOM_RULES:
                    raise SignatureRuleError(
                        f"you can define at most {MAX_CUSTOM_RULES} signatures"
                    )
                st.session_state["signature_rules"] = (
                    *current_signatures,
                    *new_signatures,
                )
                st.success(f"Added {len(new_signatures)} signature(s).")
            except SignatureRuleError as error:
                st.error(f"Could not create signature: {error}")

        signature_rules = tuple(st.session_state["signature_rules"])
        if signature_rules:
            st.subheader(f"Active signatures ({len(signature_rules)})")
            for rule in signature_rules:
                st.caption(f"SID {rule.sid}: {rule.message}")
            st.download_button(
                "Download parsed rules JSONL",
                data=signature_rules_jsonl(signature_rules),
                file_name="packetscope-signatures.jsonl",
                mime="application/x-ndjson",
            )

        st.text_input(
            "HOME_NET CIDRs",
            value=DEFAULT_HOME_NETWORKS_TEXT,
            key="home-networks-input",
            help="Comma-separated networks used to resolve $HOME_NET and $EXTERNAL_NET.",
        )
        st.caption(
            "Default HOME_NET covers private IPv4 networks and IPv6 unique-local "
            "addresses. EXTERNAL_NET is the complement."
        )

        st.subheader("Metadata-only rules (legacy JSON)")
        with st.form("import-capture-rules"):
            rule_file = st.file_uploader(
                "Upload rules JSON",
                type=["json"],
                key="custom-rule-file",
            )
            import_submitted = st.form_submit_button("Import rules")

        if import_submitted:
            if rule_file is None:
                st.error("Choose a JSON rule file to import.")
            elif rule_file.size > MAX_RULE_FILE_SIZE_BYTES:
                st.error(
                    f"Rule files are limited to {MAX_RULE_FILE_SIZE_BYTES} bytes."
                )
            else:
                try:
                    imported_rules = load_rules_json(rule_file.getvalue())
                    st.session_state["capture_rules"] = imported_rules
                    st.success(
                        f"Imported {len(imported_rules)} rule(s), replacing the "
                        "current custom rules."
                    )
                except RuleValidationError as error:
                    st.error(f"Could not import rules: {error}")

        with st.expander("Create a custom rule"):
            with st.form("create-capture-rule"):
                name = st.text_input("Rule name", max_chars=80, key="new-rule-name")
                protocol_choice = st.selectbox(
                    "Protocol",
                    ["All", "TCP", "UDP", "ICMP", "ICMPv6", "IGMP"],
                    key="new-rule-protocol",
                )
                source_ip_text = st.text_input(
                    "Source IP (optional)", key="new-rule-source-ip"
                )
                destination_ip_text = st.text_input(
                    "Destination IP (optional)", key="new-rule-destination-ip"
                )
                source_port_mode = st.selectbox(
                    "Source port filter",
                    ["All ports", "Specific port"],
                    key="new-rule-source-port-mode",
                )
                source_port_value = st.number_input(
                    "Source port",
                    min_value=0,
                    max_value=65_535,
                    value=443,
                    key="new-rule-source-port",
                )
                st.caption("The number is ignored when the filter is set to All ports.")
                destination_port_mode = st.selectbox(
                    "Destination port filter",
                    ["All ports", "Specific port"],
                    key="new-rule-destination-port-mode",
                )
                destination_port_value = st.number_input(
                    "Destination port",
                    min_value=0,
                    max_value=65_535,
                    value=443,
                    key="new-rule-destination-port",
                )
                st.caption("The number is ignored when the filter is set to All ports.")
                min_matches = st.number_input(
                    "Minimum matches",
                    min_value=1,
                    max_value=100_000,
                    value=1,
                    key="new-rule-min-matches",
                )
                window_seconds = st.number_input(
                    "Rule window (seconds)",
                    min_value=1,
                    max_value=86_400,
                    value=60,
                    key="new-rule-window",
                )
                create_submitted = st.form_submit_button("Add rule")

        if create_submitted:
            current_rules = tuple(st.session_state["capture_rules"])
            if len(current_rules) >= MAX_CUSTOM_RULES:
                st.error(f"You can define at most {MAX_CUSTOM_RULES} custom rules.")
            else:
                try:
                    new_rule = CaptureRule(
                        name=name,
                        protocol=(
                            None
                            if protocol_choice == "All"
                            else protocol_choice.lower()
                        ),
                        source_ip=_optional_rule_ip(source_ip_text, "Source IP"),
                        destination_ip=_optional_rule_ip(
                            destination_ip_text, "Destination IP"
                        ),
                        source_port=(
                            int(source_port_value)
                            if source_port_mode == "Specific port"
                            else None
                        ),
                        destination_port=(
                            int(destination_port_value)
                            if destination_port_mode == "Specific port"
                            else None
                        ),
                        min_matches=int(min_matches),
                        window_seconds=int(window_seconds),
                    )
                    if any(
                        rule.name.casefold() == new_rule.name.casefold()
                        for rule in current_rules
                    ):
                        raise RuleValidationError(
                            "rule names must be unique (case-insensitive)"
                        )
                    st.session_state["capture_rules"] = (*current_rules, new_rule)
                    st.success(f"Added rule: {new_rule.name}")
                except RuleValidationError as error:
                    st.error(f"Could not create rule: {error}")

        current_rules = tuple(st.session_state["capture_rules"])
        if current_rules:
            st.subheader(f"Active custom rules ({len(current_rules)})")
            for rule in current_rules:
                st.caption(_rule_summary(rule))
            st.download_button(
                "Download rules JSON",
                data=dump_rules_json(current_rules),
                file_name="packetscope-rules.json",
                mime="application/json",
            )
        else:
            st.info("No custom rules loaded.")
        return tuple(st.session_state["capture_rules"])


def _optional_rule_ip(value: str, label: str) -> IpAddress | None:
    if not value.strip():
        return None
    try:
        return ip_address(value.strip())
    except ValueError as error:
        raise RuleValidationError(f"{label} must be a valid IP address") from error


def _rule_summary(rule: CaptureRule) -> str:
    protocol = rule.protocol.upper() if rule.protocol is not None else "All protocols"
    destination_port = (
        str(rule.destination_port)
        if rule.destination_port is not None
        else "All ports"
    )
    return (
        f"{rule.name}: {protocol}, destination port {destination_port}, "
        f"{rule.min_matches} match(es) / {rule.window_seconds}s"
    )


def resolve_parser_executable() -> Path:
    configured_path = os.environ.get("PACKETSCOPE_PARSER")
    if configured_path:
        return Path(configured_path).expanduser()

    repository_root = Path(__file__).resolve().parents[1]
    executable_name = f"packetscope-parser{sysconfig.get_config_var('EXE') or ''}"
    for profile in ("release", "debug"):
        candidate = (
            repository_root
            / "rust"
            / "packetscope-parser"
            / "target"
            / profile
            / executable_name
        )
        if candidate.is_file():
            return candidate
    return (
        repository_root
        / "rust"
        / "packetscope-parser"
        / "target"
        / "release"
        / executable_name
    )


def render_analysis(capture_name: str, analysis: CaptureAnalysis) -> None:
    st.divider()
    st.header(f"Analysis: {capture_name}")
    metric_columns = st.columns(3)
    metric_columns[0].metric("IP packet records", f"{analysis.record_count:,}")
    metric_columns[1].metric("Unique sources", f"{analysis.distinct_source_count:,}")
    metric_columns[2].metric(
        "Unique destinations", f"{analysis.distinct_destination_count:,}"
    )

    st.subheader("Protocols")
    st.dataframe(
        [
            {"Protocol": protocol, "Records": count}
            for protocol, count in analysis.protocol_counts
        ],
        hide_index=True,
        width="stretch",
    )

    source_column, destination_column = st.columns(2)
    with source_column:
        st.subheader("Top source addresses")
        st.dataframe(
            _address_rows(analysis.top_sources),
            hide_index=True,
            width="stretch",
        )
    with destination_column:
        st.subheader("Top destination addresses")
        st.dataframe(
            _address_rows(analysis.top_destinations),
            hide_index=True,
            width="stretch",
        )

    st.subheader("Detection alerts")
    if not analysis.alerts:
        st.info("No configured detection thresholds were reached.")
    signature_alerts = tuple(
        alert for alert in analysis.alerts if isinstance(alert, SignatureAlert)
    )
    if signature_alerts:
        st.download_button(
            "Download signature alerts JSONL",
            data=signature_alerts_jsonl(signature_alerts),
            file_name="packetscope-alerts.jsonl",
            mime="application/x-ndjson",
        )
    for index, alert in enumerate(analysis.alerts, start=1):
        if isinstance(alert, SignatureAlert):
            alert_source = alert.record.source_ip
            alert_count = 1
            label = f"SID {alert.rule.sid}: {alert.rule.message}"
        else:
            alert_source = alert.source_ip
            alert_count = alert.observed_count
            label = _alert_label(alert)
        with st.expander(
            f"{index}. {label} — {alert_source} ({alert_count:,} observed)"
        ):
            if isinstance(alert, SignatureAlert):
                record = alert.record
                st.write(
                    {
                        "SID": alert.rule.sid,
                        "Revision": alert.rule.revision,
                        "Message": alert.rule.message,
                        "Classification": alert.rule.classtype,
                        "Matched content": alert.rule.content,
                        "Source": str(record.source_ip),
                        "Destination": str(record.destination_ip),
                        "Destination port": record.destination_port,
                        "Timestamp": (
                            _timestamp_text(record.timestamp)
                            if record.timestamp is not None
                            else "Unavailable"
                        ),
                    }
                )
                evidence = (record,)
            else:
                st.write(
                    {
                        "Source": str(alert.source_ip),
                        "Destination": (
                            str(alert.destination_ip)
                            if alert.destination_ip is not None
                            else "Multiple destinations"
                        ),
                        "Window": f"{alert.window_seconds} seconds",
                        "Start": _timestamp_text(alert.start_timestamp),
                        "End": _timestamp_text(alert.end_timestamp),
                        "Observed": alert.observed_count,
                    }
                )
                evidence = alert.evidence
            if (
                isinstance(alert, DetectionAlert)
                and alert.observed_ports
            ):
                st.write(
                    "Destination ports:",
                    ", ".join(map(str, alert.observed_ports)),
                )
            if (
                isinstance(alert, DetectionAlert)
                and alert.distinct_destination_count is not None
            ):
                st.write(
                    "Distinct destinations:",
                    alert.distinct_destination_count,
                )
            if isinstance(alert, RuleAlert):
                st.write("Custom rule:", alert.rule_name)
            st.caption(f"Evidence (showing at most {MAX_EVIDENCE_ROWS} records):")
            st.dataframe(
                _packet_rows(evidence[:MAX_EVIDENCE_ROWS]),
                hide_index=True,
                width="stretch",
            )

    st.subheader("Packet sample")
    st.dataframe(
        _packet_rows(analysis.sample_records),
        hide_index=True,
        width="stretch",
    )
    st.caption(
        f"Showing the first {len(analysis.sample_records)} packet records "
        "in capture order."
    )


def _address_rows(
    entries: tuple[tuple[IpAddress, int], ...],
) -> list[dict[str, str | int]]:
    return [{"Address": str(address), "Records": count} for address, count in entries]


def _packet_rows(
    records: tuple[PacketRecord, ...],
) -> list[dict[str, str | int | None]]:
    return [
        {
            "Timestamp": (
                _timestamp_text(record.timestamp)
                if record.timestamp is not None
                else "Unavailable"
            ),
            "Source": str(record.source_ip),
            "Source port": record.source_port,
            "Destination": str(record.destination_ip),
            "Destination port": record.destination_port,
            "Protocol": record.protocol,
            "TCP flags": record.tcp_flags,
        }
        for record in records
    ]


def _timestamp_text(timestamp: CaptureTimestamp) -> str:
    return f"{timestamp.seconds}.{timestamp.nanoseconds:09d}"


def _alert_label(alert: DetectionAlert | RuleAlert | SignatureAlert) -> str:
    if isinstance(alert, RuleAlert):
        return f"Custom rule: {alert.rule_name}"
    if isinstance(alert, SignatureAlert):
        return f"SID {alert.rule.sid}: {alert.rule.message}"
    return _RULE_LABELS[alert.rule]
