from collections.abc import Iterable, Iterator
from pathlib import Path

import streamlit as st

from .analysis import DEFAULT_MAX_RECORDS, AnalysisLimitError, CaptureAnalysis, analyze_records
from .dashboard import (
    render_analysis,
    render_rule_manager,
    resolve_parser_executable,
)
from .live_capture import (
    DEFAULT_CAPTURE_DIRECTORY,
    MAX_CAPTURE_STORAGE_BYTES,
    LiveCaptureError,
    LiveCaptureSession,
    capture_storage_usage,
    list_capture_files,
    list_capture_interfaces,
    start_live_capture,
)
from .live_alerts import LiveAlertProcessor, LiveAlertSnapshot
from .models import CaptureTimestamp, PacketRecord
from .parser import ParserError, RustPcapParser
from .rules import RuleAlert
from .signatures import (
    DEFAULT_HOME_NETWORKS_TEXT,
    SignatureAlert,
    SignatureAlertLimitError,
    SignatureRuleError,
    default_home_networks,
    parse_home_networks,
)

MAX_LIVE_ANALYSIS_RECORDS = 10_000_000


def main() -> None:
    st.set_page_config(page_title="PacketScope Live Monitor", layout="wide")
    st.title("PacketScope — local live monitor")
    st.caption(
        "Use only on a device and network you are authorized to monitor. "
        "This page captures one selected local interface, requests non-promiscuous "
        "mode, and excludes aggregate, remote, and known monitor-mode interfaces. "
        "It uses Wireshark's dumpcap capture engine; TShark uses the same engine "
        "and does not bypass operating-system capture permissions."
    )
    st.warning(
        "Captures are retained as PCAP files in the local PCAP folder (maximum "
        "10 GB). The oldest files are removed when more space is needed. "
        "Captured packet data is limited to 256 bytes per packet. Detection "
        "alerts are shown while capture is running; the full analysis appears "
        "after capture stops."
    )
    try:
        stored_bytes, stored_files = capture_storage_usage()
    except LiveCaptureError as error:
        st.error(f"Could not inspect the PCAP archive: {error}")
        return
    st.caption(
        f"Archive: `{DEFAULT_CAPTURE_DIRECTORY}` — {stored_files:,} file(s), "
        f"{stored_bytes / 1_000_000_000:.2f} / "
        f"{MAX_CAPTURE_STORAGE_BYTES / 1_000_000_000:.0f} GB used."
    )
    capture_rules = render_rule_manager()
    signature_rules = tuple(st.session_state.get("signature_rules", ()))
    home_network_text = st.session_state.get(
        "home-networks-input", DEFAULT_HOME_NETWORKS_TEXT
    )
    try:
        home_networks = parse_home_networks(home_network_text)
    except SignatureRuleError as error:
        st.sidebar.error(f"Invalid HOME_NET: {error}")
        return

    active_capture = st.session_state.get("live_capture")
    is_capturing = isinstance(active_capture, LiveCaptureSession)
    interface_name: str | None = None
    port: int | None = None
    max_records = DEFAULT_MAX_RECORDS
    submitted = False
    try:
        interfaces = list_capture_interfaces()
    except LiveCaptureError as error:
        st.error(f"Local capture is unavailable: {error}")
        st.caption(
            "Check that Wireshark's dumpcap is installed and this account already "
            "has authorized capture access. TShark uses the same capture engine. "
            "PacketScope will not request elevated privileges or change system "
            "permissions."
        )
        interfaces = ()

    interface_labels = {
        interface.name: (
            interface.name
            if interface.description == interface.name
            else f"{interface.name} — {interface.description}"
        )
        for interface in interfaces
    }
    if interfaces:
        with st.form("start-live-capture"):
            interface_name = st.selectbox(
                "Local interface",
                options=tuple(interface_labels),
                format_func=interface_labels.__getitem__,
                help="Choose one local interface; aggregate and remote capture are disabled.",
            )
            port_mode = st.selectbox("Port filter", ["All ports", "Specific port"])
            port = (
                int(
                    st.number_input(
                        "Port",
                        min_value=0,
                        max_value=65_535,
                        value=443,
                    )
                )
                if port_mode == "Specific port"
                else None
            )
            max_records = int(
                st.number_input(
                    "Maximum packets for live and final analysis",
                    min_value=1,
                    max_value=MAX_LIVE_ANALYSIS_RECORDS,
                    value=DEFAULT_MAX_RECORDS,
                    step=100_000,
                    help=(
                        "Live alert processing pauses at this limit, but capture "
                        "continues. Final analysis uses the same limit; archived "
                        "files remain available for smaller selections."
                    ),
                )
            )
            submitted = st.form_submit_button(
                "Start local capture",
                type="primary",
                disabled=is_capturing,
            )

    if interfaces and submitted and interface_name is not None:
        parser_executable = resolve_parser_executable()
        if not parser_executable.is_file():
            st.error(
                "The Rust parser executable was not found. Build it with "
                "`cargo build --release --manifest-path "
                "rust/packetscope-parser/Cargo.toml` or set "
                "`PACKETSCOPE_PARSER` to its path."
            )
        else:
            st.session_state.pop("live_analysis", None)
            st.session_state.pop("live_capture_name", None)
            st.session_state.pop("live_capture_error", None)
            try:
                alert_processor = LiveAlertProcessor(
                    rules=capture_rules,
                    signature_rules=signature_rules,
                    home_networks=home_networks,
                    max_records=max_records,
                )
                session = start_live_capture(
                    interface_name,
                    port,
                    alert_processor=alert_processor,
                )
                st.session_state["capture_rules"] = capture_rules
                st.session_state["signature_rules"] = signature_rules
                st.session_state["signature_home_networks"] = home_networks
                st.session_state["live_analysis_max_records"] = max_records
                st.session_state["live_capture"] = session
                st.rerun()
            except LiveCaptureError as error:
                st.error(f"Could not start local capture: {error}")

    if isinstance(st.session_state.get("live_capture"), LiveCaptureSession):
        _capture_status_fragment()

    capture_error = st.session_state.get("live_capture_error")
    if isinstance(capture_error, str):
        st.error(capture_error)
    analysis = st.session_state.get("live_analysis")
    capture_name = st.session_state.get("live_capture_name")
    if isinstance(analysis, CaptureAnalysis) and isinstance(capture_name, str):
        render_analysis(capture_name, analysis)
    render_capture_archive(analysis_enabled=not is_capturing)


@st.fragment(run_every=1)
def _capture_status_fragment() -> None:
    capture = st.session_state.get("live_capture")
    if not isinstance(capture, LiveCaptureSession):
        return
    if not capture.is_running:
        _finish_capture(capture)
        st.rerun()
        return

    st.info(
        f"Capturing on {capture.interface.name}; "
        f"{capture.seconds_elapsed} second(s) elapsed."
    )
    snapshot = capture.alert_snapshot
    if snapshot is not None:
        _render_live_alerts(snapshot)
    if st.button("Stop capture and analyze", type="primary"):
        _finish_capture(capture)
        st.rerun()


def _render_live_alerts(snapshot: LiveAlertSnapshot) -> None:
    st.subheader(f"Live alerts ({snapshot.total_alert_count:,})")
    st.caption(
        f"Analyzed {snapshot.processed_records:,} packet record(s); "
        "showing the latest 10 of 100 retained alerts."
    )
    for warning in snapshot.warnings:
        st.warning(warning)
    if not snapshot.alerts:
        st.info("No configured detection thresholds have been reached yet.")
        return

    for index, alert in enumerate(reversed(snapshot.alerts[-10:]), start=1):
        details: dict[str, str | int]
        if isinstance(alert, SignatureAlert):
            record = alert.record
            label = f"SID {alert.rule.sid}: {alert.rule.message}"
            details = {
                "Source": f"{record.source_ip}:{record.source_port}",
                "Destination": f"{record.destination_ip}:{record.destination_port}",
                "Timestamp": _live_timestamp(record.timestamp),
                "Classification": alert.rule.classtype,
            }
            evidence = (record,)
        elif isinstance(alert, RuleAlert):
            label = f"Custom rule: {alert.rule_name}"
            details = {
                "Source": str(alert.source_ip),
                "Destination": (
                    str(alert.destination_ip)
                    if alert.destination_ip is not None
                    else "Multiple destinations"
                ),
                "Window": f"{alert.window_seconds} seconds",
                "Observed": alert.observed_count,
                "End": _live_timestamp(alert.end_timestamp),
            }
            evidence = alert.evidence
        else:
            label = (
                "TCP port scan"
                if alert.rule == "tcp_port_scan"
                else "Unusual connection rate"
            )
            details = {
                "Source": str(alert.source_ip),
                "Destination": (
                    str(alert.destination_ip)
                    if alert.destination_ip is not None
                    else "Multiple destinations"
                ),
                "Window": f"{alert.window_seconds} seconds",
                "Observed": alert.observed_count,
                "End": _live_timestamp(alert.end_timestamp),
            }
            if alert.observed_ports:
                details["Ports"] = ", ".join(map(str, alert.observed_ports))
            if alert.distinct_destination_count is not None:
                details["Distinct destinations"] = alert.distinct_destination_count
            evidence = alert.evidence

        with st.expander(f"{index}. {label}", expanded=index == 1):
            st.write(details)
            st.caption("Packet evidence (first 20 records):")
            st.dataframe(
                [
                    {
                        "Timestamp": _live_timestamp(record.timestamp),
                        "Source": str(record.source_ip),
                        "Source port": record.source_port,
                        "Destination": str(record.destination_ip),
                        "Destination port": record.destination_port,
                        "Protocol": record.protocol,
                    }
                    for record in evidence[:20]
                ],
                hide_index=True,
                width="stretch",
            )


def _live_timestamp(timestamp: CaptureTimestamp | None) -> str:
    if timestamp is None:
        return "Unavailable"
    return f"{timestamp.seconds}.{timestamp.nanoseconds:09d}"


def _finish_capture(capture: LiveCaptureSession) -> None:
    capture_name = f"Live capture on {capture.interface.name}"
    try:
        with st.spinner("Stopping capture and analyzing packet metadata..."):
            capture_paths = capture.stop()
            parser_executable = resolve_parser_executable()
            analysis = analyze_records(
                _iter_capture_records(capture_paths, parser_executable),
                rules=tuple(st.session_state.get("capture_rules", ())),
                signature_rules=tuple(
                    st.session_state.get("signature_rules", ())
                ),
                home_networks=tuple(
                    st.session_state.get(
                        "signature_home_networks", default_home_networks()
                    )
                ),
                max_records=int(
                    st.session_state.get(
                        "live_analysis_max_records", DEFAULT_MAX_RECORDS
                    )
                ),
            )
        st.session_state["live_analysis"] = analysis
        st.session_state["live_capture_name"] = capture_name
        st.session_state.pop("live_capture_error", None)
    except AnalysisLimitError as error:
        st.session_state.pop("live_analysis", None)
        st.session_state.pop("live_capture_name", None)
        st.session_state["live_capture_error"] = (
            f"Post-capture analysis stopped: {error}. The PCAP files remain in "
            f"{capture.capture_directory}; select a smaller set in the archive "
            "or raise the analysis limit."
        )
    except (
        LiveCaptureError,
        OSError,
        ParserError,
        SignatureAlertLimitError,
        ValueError,
    ) as error:
        st.session_state.pop("live_analysis", None)
        st.session_state.pop("live_capture_name", None)
        st.session_state["live_capture_error"] = f"Live capture analysis failed: {error}"
    finally:
        capture.cleanup()
        st.session_state.pop("live_capture", None)


def render_capture_archive(*, analysis_enabled: bool = True) -> None:
    st.subheader("PCAP archive")
    try:
        captures = list_capture_files()
        stored_bytes, stored_files = capture_storage_usage()
    except LiveCaptureError as error:
        st.error(f"Could not read the PCAP archive: {error}")
        return

    st.caption(
        f"{stored_files:,} stored file(s); "
        f"{stored_bytes / 1_000_000_000:.2f} / "
        f"{MAX_CAPTURE_STORAGE_BYTES / 1_000_000_000:.0f} GB used. "
        "Oldest captures are rotated out as the limit is reached."
    )
    if not captures:
        st.info("No archived PCAP files yet.")
        return

    st.dataframe(
        [
            {
                "File": capture.path.name,
                "Modified": capture.modified_at.strftime("%Y-%m-%d %H:%M:%S %Z"),
                "Size (MiB)": round(capture.size_bytes / (1024 * 1024), 2),
            }
            for capture in captures
        ],
        hide_index=True,
        width="stretch",
    )

    if not analysis_enabled:
        st.info("Stop the current capture before analyzing archived files.")
        return

    selected_names = st.multiselect(
        "Choose archived captures to analyze",
        options=[capture.path.name for capture in captures],
        key="archive-capture-selection",
    )
    max_records = int(
        st.number_input(
            "Maximum packets to analyze",
            min_value=1,
            max_value=MAX_LIVE_ANALYSIS_RECORDS,
            value=DEFAULT_MAX_RECORDS,
            step=100_000,
            key="archive-analysis-max-records",
        )
    )
    analyze_selected = st.button("Analyze selected captures")

    if not analyze_selected:
        return

    selected_set = set(selected_names)
    selected_captures = tuple(
        capture for capture in captures if capture.path.name in selected_set
    )
    if not selected_captures:
        st.error("Select at least one archived PCAP file.")
        return

    parser_executable = resolve_parser_executable()
    if not parser_executable.is_file():
        st.error(
            "The Rust parser executable was not found. Build it with "
            "`cargo build --release --manifest-path "
            "rust/packetscope-parser/Cargo.toml`."
        )
        return
    try:
        home_networks = parse_home_networks(
            st.session_state.get("home-networks-input", DEFAULT_HOME_NETWORKS_TEXT)
        )
        with st.spinner("Analyzing archived PCAP files..."):
            analysis = analyze_records(
                _iter_capture_records(
                    (capture.path for capture in selected_captures),
                    parser_executable,
                ),
                rules=tuple(st.session_state.get("capture_rules", ())),
                signature_rules=tuple(
                    st.session_state.get("signature_rules", ())
                ),
                home_networks=home_networks,
                max_records=max_records,
            )
    except (
        AnalysisLimitError,
        OSError,
        ParserError,
        SignatureAlertLimitError,
        SignatureRuleError,
        ValueError,
    ) as error:
        st.error(f"Archived PCAP analysis failed: {error}")
        return

    st.session_state["live_analysis"] = analysis
    st.session_state["live_capture_name"] = (
        f"PCAP archive ({len(selected_captures)} file(s))"
    )
    st.session_state.pop("live_capture_error", None)
    st.rerun()


def _iter_capture_records(
    capture_paths: Iterable[Path],
    parser_executable: Path,
) -> Iterator[PacketRecord]:
    ordered_paths = sorted(
        capture_paths,
        key=lambda path: (path.stat().st_mtime_ns, path.name),
    )
    parser = RustPcapParser(parser_executable)
    for capture_path in ordered_paths:
        yield from parser.iter_records(capture_path)
