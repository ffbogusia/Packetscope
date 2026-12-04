# Rust PCAP Parser

The parser implementation uses Rust as requested. It is an offline command
line component, separate from the Python detection and dashboard layers.

## Parsing boundary

`packetscope-parser` accepts one PCAP or PCAPNG path and writes one normalized
JSON object per line to standard output. Errors go to standard error and
produce a non-zero exit status. It does not perform live capture or detection.

The command-line boundary is intentional: it avoids a native Python extension
and lets the Python application consume the same JSON Lines contract without
exposing parser-specific packet types. The `packetscope.RustPcapParser`
adapter invokes the CLI without a shell, streams JSON Lines into typed Python
records, and reports launch, parser, and output errors explicitly.

## Rust dependencies

- [`pcap-parser`](https://docs.rs/pcap-parser/latest/pcap_parser/) reads classic
  PCAP and PCAPNG, including streaming input and multiple PCAPNG interfaces.
- [`etherparse`](https://docs.rs/etherparse/latest/etherparse/) extracts
  Ethernet/Linux cooked/raw IP, IPv4/IPv6, TCP, UDP, and common transport
  metadata.
- [`serde`](https://serde.rs/) and
  [`serde_json`](https://docs.rs/serde_json/latest/serde_json/) serialize the
  stable output record.

The crates use MIT/Apache-2.0-compatible licenses. The parser targets Rust
1.83 or newer.

## JSON Lines record

Each emitted IP packet has this shape:

```json
{
  "timestamp": { "seconds": 1, "nanoseconds": 500000000 },
  "source_ip": "192.0.2.10",
  "destination_ip": "198.51.100.20",
  "source_port": 40000,
  "destination_port": 443,
  "protocol": "tcp",
  "protocol_number": 6,
  "tcp_flags": 2,
  "http_uri": "/rdxr020304.dat"
}
```

`timestamp` is `null` for PCAPNG Simple Packet Blocks, which do not carry a
timestamp. Ports and TCP flags are `null` when the packet does not contain
those fields. `http_uri` is optional and appears when the parser recognizes a
cleartext HTTP/1.0 or HTTP/1.1 request line, including lines reconstructed from
TCP segments. Reassembly is bounded to 2,048 flows, at most 16 KiB of buffers
per flow, and 32 out-of-order segments per flow; both the stream and
pending-segment buffers are limited to 8 KiB. Non-IP packets are skipped. The
exact cross-language contract remains subject to review under Issue #5.

## Input handling and limits

- Supported link types are Ethernet, Linux SLL, raw IP, IPv4, IPv6, and
  loopback.
- Unsupported link types, malformed packet headers, invalid timestamps, and
  truncated capture blocks fail explicitly. A packet truncated by snap length
  can still produce a record if its required headers are present.
- Input is processed incrementally; one capture block is buffered at a time,
  with a 16 MiB upper limit.
- IP fragments are not reassembled. A fragment without a parsed transport
  header has no ports.
- TCP streams are not reassembled. HTTP request lines split across packets,
  HTTP/2, and encrypted HTTPS do not produce `http_uri`.

## Validation and follow-up

Rust and Python integration tests use synthetic captures and verify TCP
metadata, timestamps, invalid capture handling, and conversion to typed Python
records. The cross-language record contract is implemented but remains
provisional until both developers review it under Issue #5.

## References

- [pcap-parser streaming and format support](https://docs.rs/pcap-parser/latest/pcap_parser/)
- [etherparse supported packet layers](https://docs.rs/etherparse/latest/etherparse/)
