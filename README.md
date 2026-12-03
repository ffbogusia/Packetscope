# Packetscope
Network traffic analysis and threat detection toolkit

## Documentation

- [Project context](docs/PROJECT_CONTEXT.md)
- [MVP scope and threat scenarios](docs/MVP_SCOPE.md)
- [Project foundation review](docs/FOUNDATION_REVIEW.md)
- [Rust PCAP parser](docs/PARSER_SELECTION.md)

## Rust PCAP parser

Run the offline parser with:

```sh
cargo run --release --manifest-path rust/packetscope-parser/Cargo.toml -- path/to/capture.pcap
```

The parser emits normalized JSON Lines to standard output and reports errors
to standard error. Only use synthetic or authorized captures.

## CI

GitHub Actions checks Rust formatting, tests, and Clippy on pushes and pull
requests. The current workflow covers the Rust parser; Python checks can be
added once the Python application and its dependency manifest exist.

Run the same checks locally from the repository root:

```sh
cargo fmt --manifest-path rust/packetscope-parser/Cargo.toml --all -- --check
cargo test --manifest-path rust/packetscope-parser/Cargo.toml --locked
cargo clippy --manifest-path rust/packetscope-parser/Cargo.toml --locked --all-targets -- -D warnings
```
