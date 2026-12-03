# Packetscope
Offline capture analysis and authorized local network monitoring

## Documentation

- [Project context](docs/PROJECT_CONTEXT.md)
- [MVP scope and threat scenarios](docs/MVP_SCOPE.md)
- [Project foundation review](docs/FOUNDATION_REVIEW.md)
- [Rust PCAP parser](docs/PARSER_SELECTION.md)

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

Install the package and run the Python/Rust integration tests with Python 3.13:

```sh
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

### Custom capture rules

The sidebar can import or export a JSON array of metadata rules, or create one
in the form. A rule can match protocol, source/destination IP, and
source/destination port. Leaving a filter unset (shown as “All”) matches any
value. `min_matches` counts matching packet records from one source within
`window_seconds`; alerts include the matching records as evidence. Rules are
declarative JSON only and cannot run code. They are applied to the uploaded
capture or to a live capture after it stops. Imported rules replace the
current custom rules for the active dashboard session.

Example:

```json
[
  {
    "name": "Repeated SSH",
    "protocol": "tcp",
    "destination_port": 22,
    "min_matches": 3,
    "window_seconds": 60
  }
]
```

Rule files are limited to 64 KiB and 100 rules. Export rules to preserve them
between dashboard sessions. The same rules are available in the separate live
monitor and are evaluated when a capture session stops.

## Separate local live monitor

The optional live monitor uses Wireshark's `dumpcap` locally and shares the
parser, detections, and custom rules with the offline dashboard. Build the
parser and start it separately:

```sh
cargo build --release --manifest-path rust/packetscope-parser/Cargo.toml
streamlit run live_app.py --server.address 127.0.0.1
```

It lists local interfaces and requires choosing exactly one. Aggregate `any`,
remote, and known monitor-mode interfaces are excluded, and `dumpcap` is asked
not to enable promiscuous mode. This cannot undo promiscuous or monitor mode
enabled elsewhere, so do not select an interface configured to monitor other
devices. The optional port filter accepts one port or “All ports” (no port
filter). A session stops after at most 300 seconds or 100 MiB, whichever comes
first, and captures at most
256 bytes per packet. Detection alerts are shown after stopping, not as a
real-time stream.

The PCAPNG file is temporary, stored locally for parsing, and removed after
analysis. It can contain packet bytes up to the configured snap length; do not
use this mode on traffic you are not authorized to inspect. PacketScope does
not request administrator privileges or change system permissions. If
`dumpcap` cannot list interfaces or start capture, configure authorized
capture access through your operating system or system administrator. Set
`PACKETSCOPE_DUMPCAP` if the executable is installed outside `PATH`.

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
