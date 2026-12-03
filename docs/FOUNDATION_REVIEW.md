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

The repository does not yet contain application source code, a Python package
or dependency manifest, automated tests, sample PCAP fixtures, Docker
configuration, or a GitHub Actions workflow. The proposed stack names Python
3.13, Streamlit, pytest, Docker, and GitHub Actions, but those tools are not
configured in the repository.

The Rust parser CLI now reads PCAP/PCAPNG and emits a provisional JSON Lines
record. The Python analysis and dashboard layers are not implemented or
connected to the CLI. The serialized record contract still needs joint review.
The architecture is therefore only partially implemented.

## Risks and constraints

- Starting implementation before both developers approve the MVP scope could
  lock in unreviewed thresholds or behavior.
- Choosing a parser before agreeing on required metadata could make one or
  more detections impossible or unreliable.
- Without synthetic PCAP fixtures, detection behavior cannot yet be
  regression-tested against both suspicious and benign traffic.
- The application must remain offline-only; live packet capture and
  confidential traffic are out of scope.

## Recommended follow-up

1. Both developers review and approve the proposed scenarios, fields, and
   thresholds in `MVP_SCOPE.md` (Issue #1).
2. Review the Rust parser and verify its supported fields and input behavior
   against synthetic fixtures (Issue #4).
3. Jointly approve the JSON Lines record and alert contracts (Issue #5).
4. Establish a minimal Python project and test setup, then add CI (Issue #6).
5. Integrate the Rust CLI with Python and add detection tests using synthetic
   suspicious and benign traffic before building the dashboard.

This is a suggested order, not a binding architecture. In particular, the
team may choose to add CI earlier so subsequent work is checked automatically.
