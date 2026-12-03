import os
import sysconfig
import tempfile
from pathlib import Path

import streamlit as st

from .analysis import (
    DEFAULT_MAX_RECORDS,
    AnalysisLimitError,
    CaptureAnalysis,
    analyze_records,
)
from .detections import DetectionConfig, DetectionRule
from .models import CaptureTimestamp, IpAddress, PacketRecord
from .parser import ParserError, RustPcapParser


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
        if uploaded_file is None:
            st.error("Choose a capture file before starting analysis.")
        elif uploaded_file.size > MAX_CAPTURE_BYTES:
            st.error(
                f"Capture is larger than the {MAX_CAPTURE_BYTES // (1024 * 1024)} MiB "
                "upload limit."
            )
        else:
            executable = _parser_executable()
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
                                max_records=DEFAULT_MAX_RECORDS,
                            )
                    st.session_state["capture_analysis"] = analysis
                    st.session_state["capture_name"] = uploaded_file.name
                except (AnalysisLimitError, OSError, ParserError, ValueError) as error:
                    st.error(f"Analysis failed: {error}")

    analysis = st.session_state.get("capture_analysis")
    if isinstance(analysis, CaptureAnalysis):
        _render_analysis(st.session_state.get("capture_name", "Capture"), analysis)


def _parser_executable() -> Path:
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


def _render_analysis(capture_name: str, analysis: CaptureAnalysis) -> None:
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
    for index, alert in enumerate(analysis.alerts, start=1):
        with st.expander(
            f"{index}. {_RULE_LABELS[alert.rule]} — {alert.source_ip} "
            f"({alert.observed_count:,} observed)"
        ):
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
            if alert.observed_ports:
                st.write(
                    "Destination ports:",
                    ", ".join(map(str, alert.observed_ports)),
                )
            if alert.distinct_destination_count is not None:
                st.write(
                    "Distinct destinations:",
                    alert.distinct_destination_count,
                )
            st.caption(f"Evidence (showing at most {MAX_EVIDENCE_ROWS} records):")
            st.dataframe(
                _packet_rows(alert.evidence[:MAX_EVIDENCE_ROWS]),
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
