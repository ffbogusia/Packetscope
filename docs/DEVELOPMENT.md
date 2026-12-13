# Developing PacketScope

Read the [contributor guidelines](../AGENTS.md) and
[project context](PROJECT_CONTEXT.md) before making changes. Run the commands
below from the repository root. The [CI workflow](../.github/workflows/ci.yml)
runs on Ubuntu with Python 3.13 and stable Rust.

## Prerequisites

Install Git, Python 3.13 with `venv` and pip, and [rustup](https://rustup.rs/).
The [Rust parser](PARSER_SELECTION.md) requires Rust 1.83 or newer and Cargo.
Install the stable toolchain and the components used by CI, then check the
active versions.

```sh
rustup toolchain install stable --component rustfmt --component clippy
rustc --version
cargo --version
```

## Python environment

Create the virtual environment once. Activate it again whenever you open
a new terminal.

### Windows PowerShell

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, use `.\.venv\Scripts\python.exe` in place of
`python` in the commands below.

### macOS and Linux

```sh
python3.13 -m venv .venv
source .venv/bin/activate
```

### Editable installation

Check that Python reports 3.13.x. Install the package and its test extra
so Python changes take effect without reinstalling.

```sh
python --version
python -m pip install --editable ".[test]"
```

## Build the parser and run tests

Build the **debug parser** before running pytest and rebuild it after Rust
changes. The [integration tests](../tests/test_parser.py) invoke
`rust/packetscope-parser/target/debug/packetscope-parser` directly.
Building only with `--release` leaves that path empty on a fresh checkout.

```sh
cargo build --manifest-path rust/packetscope-parser/Cargo.toml --locked
python -m pytest
cargo test --manifest-path rust/packetscope-parser/Cargo.toml --locked
```

The Python suite includes dashboard startup checks and uses synthetic
captures and simulated capture tools. No live traffic is required.
Some tests use executable Unix scripts. On Windows, use a Linux environment
such as WSL with its own virtual environment to reproduce the Ubuntu checks.

## Run the application

The offline dashboard can use the debug parser. The following command
creates an optimized **release build** in `rust/packetscope-parser/target/release/`.

```sh
cargo build --release --manifest-path rust/packetscope-parser/Cargo.toml --locked
```

Start the offline dashboard locally.

```sh
python -m streamlit run app.py --server.address 127.0.0.1
```

See the [README](../README.md) for parser selection and the separate optional
live monitor, or the [Polish guide](USER_GUIDE_PL.md) for setup and launch
instructions.

## Checks before review

Run both test suites above, then check Rust formatting, Clippy warnings,
and whitespace in your changes.

```sh
cargo fmt --manifest-path rust/packetscope-parser/Cargo.toml --all -- --check
cargo clippy --manifest-path rust/packetscope-parser/Cargo.toml --locked --all-targets -- -D warnings
git diff --check
```

If you have staged changes, also run `git diff --cached --check`.

## Contribution workflow

1. Start from a GitHub issue and use one feature branch per task.
2. Agree on shared interfaces and data contracts with the other contributor
   before implementing dependent changes. Document any agreed changes.
3. Keep commits focused and descriptive. Run relevant tests before proposing
   a commit.
4. Link the issue in your pull request, summarize the changes and test results,
   report any checks you could not run, and request review before merging.

## Captures and test fixtures

Use only synthetic or authorized traffic. Never commit confidential captures,
local `PCAP/` archives, or secrets. Prefer generating synthetic captures in a
temporary test directory, as the parser tests do.

Git ignores PCAP and PCAPNG files, including compressed copies, by default.
If a synthetic fixture must be tracked, obtain both contributors' approval,
document its origin and purpose, and add an exception for that exact path
in the [root ignore file](../.gitignore). Keep fixtures outside `PCAP/`.

For [detection scenarios](MVP_SCOPE.md), test both suspicious and benign
traffic and document false positives, resource limits, and other limitations.
