# PacketScope- Project Context v0.1

Project version: PACKETSCOPE-V01
Status: Planning

## Goal
Build an open-source Python application for offline PCAP/PCAPNG analysis, network traffic investigation and detection of potentially suspicious behavior.

## MVP
- Load and validate PCAP/PCAPNG files.
- Extract source/destination IPs, ports and protocol information.
- Display network traffic statistics.
- Detect potential port scanning and unusual connection rates.
- Show explainable alerts with supporting evidence.
- Provide a Streamlit dashboard.

## Proposed stack
Python 3.13, Streamlit, pytest, Docker, GitHub Actions, and a Rust 1.83+
offline parser CLI that emits JSON Lines.

## Architecture
PCAP file -> Rust validation/parser -> JSON Lines traffic records -> Python
detection engine -> alerts -> Streamlit dashboard.

## Collaboration
Two contributors. Work through GitHub Issues, feature branches, Pull Requests and code review. Both contributors participate in technical decisions.

## Security
Offline analysis only. No live capture or confidential traffic. Use synthetic or authorized test samples. Document detection limitations and false positives.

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
detection alerts. The MVP scope, thresholds, and cross-language record/alert
contracts still require approval from both developers.

## Next step
Review the MVP thresholds and alert contract, then test the dashboard with
authorized captures before considering deployment.
