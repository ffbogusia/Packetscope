# Packetscope
Network traffic analysis and threat detection toolkit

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
