# PCAP Parsing Approach

This document records the options for Issue #4. It proposes a library and
validation plan; the final selection requires agreement from both developers.

## Required capabilities

The MVP parser must:

- Read PCAP and PCAPNG files offline.
- Provide timestamps, source and destination IP addresses, transport protocol,
  ports, and TCP flags where applicable.
- Support iterative packet processing so a capture need not be loaded fully
  into memory.
- Keep parser-specific packet objects behind a parsing boundary. The shared
  record contract will be finalized in Issue #5.
- Run on the project's target Python 3.13 runtime.
- Report invalid or unsupported input explicitly.

## Options considered

| Option | PCAP / PCAPNG | Runtime and Python notes | License | Assessment |
| --- | --- | --- | --- | --- |
| **dpkt** | Has separate PCAP and PCAPNG reader modules; supports direct packet parsing. | Small Python library. Its published PyPI classifiers do not establish Python 3.13 support, so compatibility must be verified in the project environment. | BSD 3-Clause | Closest fit for the MVP's small set of fields, if the Python 3.13 and fixture checks pass. |
| **Scapy** | Reads PCAP files and provides a PCAPNG reader. | Scapy's PyPI metadata lists Python 3.13. It offers much broader packet manipulation and protocol functionality than this MVP needs. | GPL-2.0-only | Technically capable, but the project should confirm the license is acceptable before adoption. |
| **PyShark** | Reads capture files through Wireshark's `tshark`. | Requires the external `tshark` executable in addition to the Python package. | MIT | Useful when Wireshark dissector output is required; adds an external runtime not needed for the MVP fields. |

## Recommendation

Use **dpkt as the first candidate**, behind a small offline parsing adapter.
The MVP currently needs common network metadata rather than Wireshark's full
dissector output; dpkt has dedicated PCAP and PCAPNG readers and a permissive
BSD 3-Clause license.

This is conditional, not a final dependency decision. Before adopting dpkt,
verify it on Python 3.13 and against synthetic PCAP and PCAPNG fixtures. If
that check fails, reassess Scapy and resolve its GPL-2.0-only licensing
implications before selecting it. Do not add a package dependency until both
developers agree.

## Validation required before adoption

The short compatibility check should cover:

- PCAP and PCAPNG files with IPv4 and IPv6 TCP/UDP packets.
- Correct timestamps, addresses, ports, protocol numbers, and TCP flags.
- PCAPNG interface and timestamp handling relevant to the selected fixtures.
- Empty, truncated, and unsupported-link-type captures, with explicit errors
  rather than silent success.
- Iteration over records without retaining the entire capture in memory.
- Installation and execution under Python 3.13.

Fixtures should be synthetic and should include benign as well as suspicious
traffic. The parser should only extract records; detection thresholds and
alert construction remain in separate modules.

## Approval

Both developers should confirm:

- The parser library and its license are acceptable.
- The required PCAP/PCAPNG behavior is sufficient for the MVP.
- The Python 3.13 fixture check passes.

Until then, dpkt is a recommendation only and Issue #4 remains open.

## References

- [dpkt project and documentation](https://github.com/kbandla/dpkt)
- [dpkt PCAP reader source](https://github.com/kbandla/dpkt/blob/master/dpkt/pcap.py)
- [dpkt PCAPNG reader source](https://github.com/kbandla/dpkt/blob/master/dpkt/pcapng.py)
- [dpkt PyPI metadata](https://pypi.org/project/dpkt/)
- [Scapy PCAP reading documentation](https://scapy.readthedocs.io/en/latest/usage.html#reading-pcap-files)
- [Scapy PCAPNG reader API](https://scapy.readthedocs.io/en/latest/api/scapy.utils.html#scapy.utils.PcapNgReader)
- [Scapy PyPI metadata](https://pypi.org/project/scapy/)
- [Scapy license](https://github.com/secdev/scapy/blob/master/LICENSE)
- [PyShark project and requirements](https://github.com/KimiNewt/pyshark)
