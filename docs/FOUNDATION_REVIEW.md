# PacketScope Foundation Review

This review records the repository baseline against the project context and
MVP requirements for Issue #3. It is a planning document, not an architectural
decision.

## Current foundation

- The README describes PacketScope as a network traffic analysis and threat
  detection toolkit and links to the project documentation.
- `AGENTS.md` records development, testing, collaboration, and security
  guidelines.
- `docs/PROJECT_CONTEXT.md` defines the goal, proposed stack, high-level
  analysis flow, and collaboration constraints.
- `docs/MVP_SCOPE.md` proposes two MVP detection scenarios, their required
  metadata, alert evidence, false-positive risks, and limitations. The
  scenarios and initial thresholds still require agreement by both
  developers.
- `.gitignore` contains Python-related exclusions.

## Gaps before implementation

The repository now contains a minimal Python package targeting 3.13, a Rust
CLI adapter, synthetic integration tests, and GitHub Actions checks for both
languages.
The Streamlit dashboard now connects the parser, analysis summary, built-in
detections, legacy JSON metadata rules, and a supported subset of
Suricata-style HTTP signatures. At the time of this review, the Rust parser extracted request URIs only from
single-packet HTTP/1 request lines. The parser now performs bounded TCP stream
reassembly for split HTTP/1 requests. Sample capture fixtures and Docker
configuration are not implemented. A separate live-monitor dashboard captures
one selected local interface with `dumpcap`, requesting non-promiscuous mode;
it uses the host account's existing capture permissions and cannot undo a
mode enabled elsewhere.

The Python adapter consumes the Rust parser's provisional JSON Lines record.
The Python detection engine implements the two proposed MVP heuristics and
tests both suspicious and benign synthetic traffic. The serialized record and
alert contracts and detection thresholds still need joint review.

## Risks and constraints

- Starting implementation before both developers approve the MVP scope could
  lock in unreviewed thresholds or behavior.
- Choosing a parser before agreeing on required metadata could make one or
  more detections impossible or unreliable.
- Without synthetic PCAP fixtures, detection behavior cannot yet be
  regression-tested against both suspicious and benign traffic.
- Live monitoring must remain local, authorized, storage-bounded, and separate
  from uploaded-capture analysis. Retained captures can contain packet bytes
  and must not be committed or shared without authorization.
- The application must not change system capture privileges or silently
  expand an interface selection to all interfaces.

## Recommended follow-up

1. Both developers review and approve the proposed scenarios, fields, and
   thresholds in `MVP_SCOPE.md` (Issue #1).
2. Review the Rust parser and verify its supported fields and input behavior
   against synthetic fixtures (Issue #4).
3. Jointly approve the JSON Lines record and alert contracts (Issue #5).
4. Jointly approve or tune the implemented detection defaults and alert
   contract.
5. Review the custom-rule schema and test dashboard workflows with authorized
   PCAP captures.
6. Test the live monitor only on a local interface and with capture access
   already authorized for the user account.

This is a suggested order, not a binding architecture. In particular, the
team may choose to add CI earlier so subsequent work is checked automatically.
