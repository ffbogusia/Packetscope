import streamlit as st

from .analysis import DEFAULT_MAX_RECORDS, AnalysisLimitError, CaptureAnalysis, analyze_records
from .dashboard import (
    render_analysis,
    render_rule_manager,
    resolve_parser_executable,
)
from .live_capture import (
    MAX_CAPTURE_DURATION_SECONDS,
    LiveCaptureError,
    LiveCaptureSession,
    list_capture_interfaces,
    start_live_capture,
)
from .parser import ParserError, RustPcapParser
from .signatures import (
    DEFAULT_HOME_NETWORKS_TEXT,
    SignatureAlertLimitError,
    SignatureRuleError,
    default_home_networks,
    parse_home_networks,
)


def main() -> None:
    st.set_page_config(page_title="PacketScope Live Monitor", layout="wide")
    st.title("PacketScope — local live monitor")
    st.caption(
        "Use only on a device and network you are authorized to monitor. "
        "This page captures one selected local interface, requests non-promiscuous "
        "mode, and excludes aggregate, remote, and known monitor-mode interfaces. "
        "It cannot change a mode already enabled by the operating system or "
        "another process."
    )
    st.warning(
        "Each session stops after at most 5 minutes or 100 MiB. Packet data is "
        "limited to 256 bytes per packet in a temporary local PCAPNG file; the "
        "file is removed after analysis. Alerts appear after capture stops."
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
    try:
        interfaces = list_capture_interfaces()
    except LiveCaptureError as error:
        st.error(f"Local capture is unavailable: {error}")
        st.caption(
            "Check that dumpcap is installed and that your account already has "
            "capture permission. PacketScope will not request elevated privileges "
            "or change system permissions."
        )
        return

    interface_labels = {
        interface.name: (
            interface.name
            if interface.description == interface.name
            else f"{interface.name} — {interface.description}"
        )
        for interface in interfaces
    }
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
        duration_seconds = int(
            st.number_input(
                "Maximum session duration (seconds)",
                min_value=1,
                max_value=MAX_CAPTURE_DURATION_SECONDS,
                value=60,
            )
        )
        submitted = st.form_submit_button(
            "Start local capture",
            type="primary",
            disabled=is_capturing,
        )

    if submitted and interface_name is not None:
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
                session = start_live_capture(
                    interface_name,
                    port,
                    duration_seconds,
                )
                st.session_state["capture_rules"] = capture_rules
                st.session_state["signature_rules"] = signature_rules
                st.session_state["signature_home_networks"] = home_networks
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
        f"{capture.seconds_remaining} second(s) remaining."
    )
    if st.button("Stop capture and analyze", type="primary"):
        _finish_capture(capture)
        st.rerun()


def _finish_capture(capture: LiveCaptureSession) -> None:
    capture_name = f"Live capture on {capture.interface.name}"
    try:
        with st.spinner("Stopping capture and analyzing packet metadata..."):
            capture_path = capture.stop()
            parser_executable = resolve_parser_executable()
            analysis = analyze_records(
                RustPcapParser(parser_executable).iter_records(capture_path),
                rules=tuple(st.session_state.get("capture_rules", ())),
                signature_rules=tuple(
                    st.session_state.get("signature_rules", ())
                ),
                home_networks=tuple(
                    st.session_state.get(
                        "signature_home_networks", default_home_networks()
                    )
                ),
                max_records=DEFAULT_MAX_RECORDS,
            )
        st.session_state["live_analysis"] = analysis
        st.session_state["live_capture_name"] = capture_name
        st.session_state.pop("live_capture_error", None)
    except (
        AnalysisLimitError,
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
