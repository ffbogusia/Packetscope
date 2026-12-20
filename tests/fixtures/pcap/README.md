# Synthetic PCAP fixtures for Issue #9

`generate.py` builds every frame offline with the Python 3.13 standard library.
It uses only RFC 5737 documentation addresses, locally administered MAC
addresses, and fixed timestamps starting at second 1. The files contain
Ethernet II and IPv4 headers with TCP or UDP headers, no application payload,
and no captured traffic.

| File | Bytes | Contents | Expected default MVP alerts |
| --- | ---: | --- | --- |
| `benign_basic.pcap` | 560 | Two TCP handshakes on ports 80 and 443 and a UDP exchange on port 53. Eight packets one second apart. | None |
| `port_scan.pcap` | 1,424 | 20 TCP SYNs to ports 10000–10019, one second apart. | One `tcp_port_scan` (20 distinct ports within 60 seconds) |
| `high_connection_rate.pcap` | 7,024 | 100 TCP SYNs from ports 40000–40099 to port 443, 50 ms apart. | One `unusual_connection_rate` (100 records within 10 seconds) |

The client is `192.0.2.10`. The TCP server is `198.51.100.20` and the UDP
server is `198.51.100.53`. The rate detector counts records, including
connection attempts. A single destination port keeps the rate case below
the scan threshold. These examples exercise the heuristics and do not
establish malicious intent.

From the repository root, regenerate the three files in place with
`python3.13 tests/fixtures/pcap/generate.py`. Pass an existing directory as
the final argument to write copies there instead.

With the [development environment](../../../docs/DEVELOPMENT.md) active, run

```sh
cargo build --manifest-path rust/packetscope-parser/Cargo.toml --locked
python -m pytest tests/test_pcap_fixtures.py -v
```

The tests parse each file with the Rust debug executable, check Python
records and alerts, and compare regenerated copies byte for byte in a
temporary directory. Keep all real captures out of this directory.
