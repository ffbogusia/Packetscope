# PacketScope MVP Scope

This document defines the initial scope for the PacketScope MVP. It records
the proposed detections and packet fields for Issue 1. Initial thresholds are
configurable working defaults and still require confirmation from both
developers.

## MVP detections

### 1. TCP port scan

#### Purpose

Detect a source host that attempts to contact many destination ports on the
same target host within a short time window.

#### Detection conditions

An alert is raised when one source IP reaches at least 20 distinct destination
ports on the same destination IP within 60 seconds. The current detector
counts TCP packets with SYN set and ACK clear. A record without a timestamp or
destination port cannot contribute.

This threshold is an initial default for tuning and is not an established
project constant.

#### Required packet fields

| Field | Purpose |
| --- | --- |
| timestamp | Place records in a time window |
| source IP | Identify the scanning host |
| destination IP | Identify the scanned host |
| source port | Preserve normalized flow context |
| destination port | Count distinct contacted ports |
| transport protocol | Limit the detection to TCP |
| TCP flags | Prefer SYN connection attempts |

#### Expected alert

The alert should contain the source IP, destination IP, time window, number of
distinct destination ports, and packet evidence references.

Example:

```text
TCP port scan
Source: 192.0.2.10
Destination: 198.51.100.20
Ports observed: 22, 80, 443, 8080
Window: 60 seconds
```

#### False-positive risks

- Network monitoring, vulnerability assessment, or approved discovery scans
- Application clients opening several ports in parallel
- Packet-loss or capture gaps that hide SYN/ACK packets
- NAT or shared hosts representing many users as one source IP

### 2. Unusual connection rate

#### Purpose

Detect a source host that creates an unusually high number of connection
records in a short time window.

#### Detection conditions

An alert is raised when one source IP produces at least 100 TCP or UDP packet
records within 10 seconds. The current detector counts packet records, not
deduplicated flows, so retransmissions may increase the count. Records without
a timestamp or transport ports cannot contribute.

This threshold is an initial default for tuning and is not an established
project constant.

#### Required packet fields

| Field | Purpose |
| --- | --- |
| timestamp | Place records in a time window |
| source IP | Identify the active host |
| destination IP | Provide evidence context |
| source port | Distinguish connection records |
| destination port | Distinguish connection records |
| transport protocol | Aggregate or filter by protocol |

#### Expected alert

The alert should contain the source IP, destination IPs or destination count,
time window, connection-record count, and evidence references.

Example:

```text
Unusual connection rate
Source: 192.0.2.10
Connection records: 100
Window: 10 seconds
Destinations: 15
```

#### False-positive risks

- Peer-to-peer or content-delivery traffic
- Service health checks and monitoring systems
- Retries or retransmissions that inflate packet counts
- Bulk transfer, streaming, or load-testing activity
- DHCP, NAT, or proxy systems aggregating traffic behind one IP

## Shared normalized record

Both detections should consume normalized records rather than parser-specific
packet objects. The minimum shared contract is:

- `timestamp`
- `source_ip`
- `destination_ip`
- `source_port`
- `destination_port`
- `protocol`
- `tcp_flags` (optional for non-TCP records)

The Rust parser serializes `timestamp` as seconds plus nanoseconds. It can be
`null` for PCAPNG Simple Packet Blocks, which do not store timestamps; ports
are `null` when the packet does not expose a TCP/UDP transport header. The
parser also emits `protocol_number`. These serialization details are
provisional until the shared model is approved under Issue #5.

The current Python detector emits an alert with the triggering source, target
when applicable, observed count, time window, and packet records used as
evidence. It emits only the first matching alert per source/target for port
scans and per source for connection rate in one capture. Input records must be
ordered by timestamp; records with a null timestamp are ignored.

The offline Streamlit dashboard runs the Rust parser locally, shows protocol
and top-address statistics, and limits uploads to 100 MiB and analysis to
1,000,000 packet records. Alert evidence and packet samples show metadata, not
packet payload contents.

Custom JSON rules can filter by protocol, source/destination IP, and
source/destination port. An omitted filter matches any value (“All”). A rule
alerts after `min_matches` packet records from one source within
`window_seconds`; rules are data-only and cannot run code. Rule imports replace
the current custom rules in the dashboard session. The same rules can also be
applied after a separate live-capture session ends.

The dashboard also accepts a limited Suricata-style HTTP rule subset:
`alert http`, `$HOME_NET`/`$EXTERNAL_NET`, `->`,
`flow: to_server,established`, literal `content`, `nocase`, `http_uri`,
`sid`/`rev`, metadata/references, and `threshold: type limit, track by_src`.
Unsupported options fail explicitly. `#alert` lines are comments and remain
disabled. `HOME_NET` defaults to private IPv4 and IPv6 unique-local ranges but
can be changed in the dashboard. The Rust parser reassembles bounded directional
TCP streams for split cleartext HTTP/1 request lines; live capture uses TShark's
TCP reassembly. Offline reassembly is limited to 2,048 concurrent flows, an
8 KiB stream buffer plus an 8 KiB pending-segment buffer, and 32 out-of-order
segments per flow. HTTP/2 and encrypted HTTPS remain unsupported.
`flow: established` uses the ACK flag as a heuristic, not stateful TCP tracking.
Matching signature alerts can be downloaded as JSONL; that export includes the
extracted URI.
Signature matching stops with an explicit error after 10,000 alerts per analysis
to bound result size.

## Scope boundaries

- Offline analysis operates on supplied PCAP/PCAPNG files.
- The separate optional live monitor captures only one selected local
  interface, requests non-promiscuous mode, and excludes aggregate, remote, and
  known monitor-mode interfaces. It cannot undo promiscuous or monitor mode
  enabled elsewhere.
- Live capture continues until manually stopped and stores `.pcap` files in
  the project `PCAP/` directory. Wireshark's ring buffer rotates approximately
  64 MiB files and removes the oldest closed captures to keep the archive at
  or below 10 GB. Capture duration is not capped; post-capture analysis is
  limited to 1,000,000 packet records by default and can be raised to
  10,000,000 in the live dashboard. Retained archive files can be selected and
  reanalyzed one or more at a time in chronological order. Each packet is
  still limited to 256 captured bytes.
- Built-in detections, custom rules, and supported HTTP signatures are evaluated
  from TShark's packet metadata stream and displayed while capture is active.
  The full traffic summary is computed after capture stops. Live alert
  processing uses the configured packet-record limit; capture and archival
  continue if that analysis limit is reached.
- HTTP URI signatures inspect cleartext HTTP/1 request lines, including lines
  reconstructed across bounded TCP flows. They do not detect encrypted HTTPS or
  HTTP/2.
- The MVP does not infer intent or attribute activity to a person.
- Alerts are evidence-based suggestions, not confirmed compromises.
- Benign and malicious test cases must cover both detections.
- Thresholds should be exposed as configuration, not hard-coded into parsing
  or dashboard code.

## Assumptions and limitations

- A capture may be incomplete and may not include both directions of traffic.
- Relative timestamps must be converted to a consistent UTC datetime or
  monotonic capture timestamp.
- A correct packet parser is required to provide protocol and TCP flag
  metadata.
- Visibility is limited to traffic present in the capture.
- Local live capture depends on OS-level Wireshark `dumpcap` permissions and
  interface availability. TShark uses the same capture engine; changing to it
  does not bypass OS permissions. PacketScope does not elevate privileges or
  change permissions.
- A selected interface may expose traffic from more than one device depending
  on the local network configuration; use only interfaces and traffic that are
  authorized for inspection, and do not select an interface configured to
  monitor other devices. Retained PCAP files may include packet bytes even
  though the UI displays metadata only; the user is responsible for handling
  and removing authorized capture data appropriately.
- An alert JSONL export includes HTTP request URIs and may contain sensitive
  query values. Treat it as capture data and share it only when authorized.
- IP addresses and ports alone cannot identify application behavior or intent.
- NAT, tunneling, fragmentation, and IP spoofing can affect detection accuracy.
- A default threshold may generate false positives without tuning.
- Counting connection-rate packet records can count retransmissions and
  multiple packets from the same flow.

## Approval

The initial detection rules are implemented with configurable defaults. Before
the rules are treated as approved MVP behavior:

- Both developers confirm the two selected scenarios.
- Both developers agree on the required packet fields.
- Both developers approve or replace the proposed thresholds.
- Both developers document any approved assumptions or limitations.
