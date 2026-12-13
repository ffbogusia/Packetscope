# PacketScope- Project Context v0.1

Project version: PACKETSCOPE-V01
Status: Planning

## Goal
Build an open-source Python application for offline PCAP/PCAPNG analysis,
network traffic investigation, and detection of potentially suspicious
behavior, with a separate optional local live monitor.

## MVP
- Load and validate PCAP/PCAPNG files.
- Extract source/destination IPs, ports and protocol information.
- Display network traffic statistics.
- Detect potential port scanning and unusual connection rates.
- Show explainable alerts with supporting evidence.
- Provide a Streamlit dashboard.
- Provide a separate bounded dashboard for authorized local capture on one
  selected interface.

## Proposed stack
Python 3.13, Streamlit, pytest, Docker, GitHub Actions, and a Rust 1.83+
offline parser CLI that emits JSON Lines.

## Architecture
PCAP file -> Rust validation/parser -> JSON Lines traffic records -> Python
detection engine -> alerts -> Streamlit dashboard.

## Collaboration
Two contributors. Work through GitHub Issues, feature branches, Pull Requests and code review. Both contributors participate in technical decisions.

## Security
Use synthetic or authorized test samples only. The optional live monitor uses
one selected local interface, requests non-promiscuous mode, and excludes the
aggregate `any` interface. It cannot undo promiscuous or monitor mode enabled
elsewhere. Live capture files are retained in the project's `PCAP/` directory
and rotated under a 10 GB storage limit. PacketScope does not elevate privileges
or change system permissions. Document detection
limitations and false positives.

## Current status
Repository and GitHub Project created. The initial MVP scenarios and project
foundation are documented; the MVP scope still requires approval from both
developers. A Rust PCAP/PCAPNG parser CLI is implemented as an initial
component. A minimal Python 3.13 package now streams and validates its JSONL
output, with synthetic integration tests. Configurable Python detections for
TCP port scans and unusual connection rates are implemented and covered by
synthetic suspicious/benign tests. Initial GitHub Actions checks cover Rust
formatting, tests, Clippy, and Python/Rust integration. A local Streamlit
dashboard connects upload, parser, summary statistics, and explainable
detection alerts. Users can import and create Suricata-style HTTP signatures
from a supported subset, which run against extracted cleartext HTTP/1 request
URIs; legacy JSON metadata rules remain available. A separate local live
monitor uses TShark through Wireshark's `dumpcap` capture engine, streams
packet metadata to the detection engines for alerts during capture, and writes
a 10 GB rotating PCAP archive. Capture continues until manually stopped and
depends on the account's existing operating-system permissions. The MVP scope,
thresholds, and cross-language record/alert contracts still require approval
from both developers.

## Next step
Review the MVP thresholds, alert contract, and custom-rule schema; then test
both dashboards with authorized synthetic or local captures before considering
deployment.
