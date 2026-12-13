# Packetscope
Offline capture analysis and authorized local network monitoring

## Documentation

- [Project context](docs/PROJECT_CONTEXT.md)
- [MVP scope and threat scenarios](docs/MVP_SCOPE.md)
- [Project foundation review](docs/FOUNDATION_REVIEW.md)
- [Rust PCAP parser](docs/PARSER_SELECTION.md)
- [Configuration and launch guide (Polish)](docs/USER_GUIDE_PL.md)

## Contributing

Follow the [development guide](docs/DEVELOPMENT.md) to set up Python 3.13
and Rust and run the local checks. Use one branch per issue and link the
issue in your pull request for review.

## Rust PCAP parser

Build and run the offline parser with:

```sh
cargo build --release --manifest-path rust/packetscope-parser/Cargo.toml
cargo run --release --manifest-path rust/packetscope-parser/Cargo.toml -- path/to/capture.pcap
```

The parser emits normalized JSON Lines to standard output and reports errors
to standard error. The Python package can stream those records directly:

```python
from packetscope import RustPcapParser

parser = RustPcapParser(
    "rust/packetscope-parser/target/release/packetscope-parser"
)
for record in parser.iter_records("path/to/capture.pcap"):
    print(record.protocol, record.source_ip, record.destination_ip)
```

The release build above is for running the parser. The Python integration
tests look for the debug executable in `rust/packetscope-parser/target/debug/`.
Activate your Python 3.13 environment and run these commands from the
repository root.

```sh
cargo build --manifest-path rust/packetscope-parser/Cargo.toml --locked
python -m pip install --editable ".[test]"
python -m pytest
```

Only use synthetic or authorized captures.

## MVP detections

The Python detection engine accepts parser records (or any iterable of
`PacketRecord`) and yields explainable alerts:

```python
from packetscope import DetectionEngine, RustPcapParser

records = RustPcapParser("path/to/packetscope-parser").iter_records(
    "path/to/capture.pcap"
)
for alert in DetectionEngine().detect(records):
    print(alert.rule, alert.source_ip, alert.observed_count, alert.evidence)
```

Default thresholds are the tentative values in `docs/MVP_SCOPE.md` and can be
overridden with `DetectionConfig`. The detector uses TCP SYN packets without
ACK for port scans and counts TCP/UDP packet records for connection rate.
Records without timestamps are ignored; timestamped records must be ordered.
Only the first alert for each source/target or source is emitted per capture.
These rules are explainable heuristics, not proof of malicious activity.

## Offline Streamlit dashboard

Build the Rust parser and install PacketScope with its test dependencies:

```sh
cargo build --release --manifest-path rust/packetscope-parser/Cargo.toml
python -m pip install --editable ".[test]"
```

Start the dashboard on the local machine:

```sh
streamlit run app.py --server.address 127.0.0.1
```

The dashboard looks for the parser in the Rust `target/release` or
`target/debug` directory. Set `PACKETSCOPE_PARSER` to use another executable.
It accepts captures up to 100 MiB and analyzes at most 1,000,000 packet
records. The summary includes protocol counts, top source/destination
addresses, a packet sample, and detection alerts with packet evidence.

### Suricata-style HTTP signatures

Import a `.rules`/`.txt` file or paste one rule into the sidebar. The parser
supports a documented subset used by HTTP signatures: `alert http`, `$HOME_NET`
and `$EXTERNAL_NET`, `->`, `flow: to_server,established`, literal `content`,
`nocase`, `http_uri`, `msg`, `classtype`, `sid`, `rev`, `reference`, `metadata`,
and `threshold: type limit, track by_src`. Unsupported options are rejected
instead of silently ignored. Lines beginning with `#` are comments; in
particular, `#alert` signatures are disabled and will not be imported as active.

`HOME_NET CIDRs` is configurable in the sidebar. The default is private IPv4
space plus IPv6 unique-local space, and `$EXTERNAL_NET` means addresses outside
that set. `flow: established` currently uses the TCP ACK flag as a heuristic,
not full stateful TCP tracking.

The Rust parser reassembles bounded directional TCP streams to extract split
cleartext HTTP/1 request lines; live capture uses TShark's TCP reassembly.
Reassembly is limited to 2,048 concurrent flows, at most 16 KiB of buffers per
flow, and 32 out-of-order segments per flow; stream and pending-segment buffers
are each capped at 8 KiB. It does not parse HTTP/2 or decrypt HTTPS, so
encrypted traffic will not match.
The dashboard can download parsed signatures as JSONL and matching alerts as
JSONL. Alert JSONL includes the extracted URI, which may contain sensitive
query values; handle it as capture data.

Rule files are limited to 64 KiB and 100 active signatures. Analysis stops with
an explicit error if signature matching exceeds 10,000 alerts. The sidebar
also retains legacy JSON metadata rules for protocol, addresses, ports, and
record-count thresholds; those do not inspect HTTP content. Rules are applied
to uploaded captures and to live packet metadata during capture.

## Separate local live monitor

The optional live monitor uses TShark locally, which captures through
Wireshark's `dumpcap` engine. TShark writes the rotating PCAP archive and
streams packet metadata to the detection engines so built-in detections,
custom rules, and HTTP signatures can alert during capture. Build the parser
and start it separately:

```sh
cargo build --release --manifest-path rust/packetscope-parser/Cargo.toml
streamlit run live_app.py --server.address 127.0.0.1
```

It lists local interfaces and requires choosing exactly one. Aggregate `any`,
remote, and known monitor-mode interfaces are excluded, and TShark is asked
not to enable promiscuous mode. This cannot undo promiscuous or monitor mode
enabled elsewhere, so do not select an interface configured to monitor other
devices. The optional port filter accepts one port or “All ports” (no port
filter). Capture continues until manually stopped; files are saved in the
project's `PCAP/` folder as classic `.pcap` files. TShark's ring-buffer
rotation keeps the archive below 10 GB and removes the oldest closed captures
as needed. Files rotate at approximately 64 MiB, and the snap length remains
limited to 256 bytes per packet. Alerts are shown during capture; the full
traffic summary appears after stopping. The dashboard lists retained captures
and can reanalyze one or more files in chronological order. Capture duration is
unbounded; post-capture analysis defaults to 1,000,000 packet records and can
be raised to 10,000,000. Reaching the analysis limit leaves the archived files
available for a smaller selection or a later analysis.

Live alert processing uses the same packet-record limit configured in the
capture form. If that limit is reached, capture and PCAP archiving continue,
but live alert processing pauses and the dashboard displays a warning. Set
`PACKETSCOPE_TSHARK` if TShark is installed outside `PATH`.

`dumpcap` is Wireshark's dedicated capture engine and is also used by TShark.
Switching to TShark does not bypass operating-system capture permissions. If
the account cannot list interfaces or start capture, configure authorized
capture access through the operating system or system administrator; PacketScope
does not request administrator privileges or change permissions. Set
`PACKETSCOPE_DUMPCAP` if the executable is installed outside `PATH`. The
retained PCAP files may contain sensitive packet data; use this mode only on
traffic you are authorized to inspect and manage the `PCAP/` archive
accordingly.

## CI

GitHub Actions checks Rust formatting, tests, and Clippy, builds the parser,
then runs the Python 3.13 tests against the Rust CLI on pushes and pull
requests.

Run the same checks locally from the repository root:

```sh
cargo fmt --manifest-path rust/packetscope-parser/Cargo.toml --all -- --check
cargo test --manifest-path rust/packetscope-parser/Cargo.toml --locked
cargo clippy --manifest-path rust/packetscope-parser/Cargo.toml --locked --all-targets -- -D warnings
cargo build --manifest-path rust/packetscope-parser/Cargo.toml --locked
python -m pip install --editable ".[test]"
python -m pytest
```
