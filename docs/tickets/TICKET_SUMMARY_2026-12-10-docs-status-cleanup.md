# OSBC: documentation status cleanup (2026-12-10)

## Description
Several documents were stale after the journal shipping (#166), journal retention (#167), NENA call data preservation (#168), multipart sibling screening (#169) and preemption (#170) changes and the HA work. They still said HA uses keepalived (the code uses the in-tree HA service, `internal/ha`, `osbc-ha`), had old statuses, and did not record three owner decisions of 2026-12-10.

## Acceptance Criteria
- README status paragraph is dated 2026-12-10 and matches what the code builds and what it does not.
- No document says HA uses keepalived or VRRP, except as the superseded original decision in the roadmap.
- AudioCodes parity matrix rows carry [x], [~] or [ ] by real state.
- Topology hiding is stated as not implemented; the owner decision (internal addresses only: Via, Record-Route, Contact rewrite) is recorded.
- Two further owner decisions are recorded as planned, not done: a configurable per-trunk limit (default about 32 KB) for the retransmitted 200, over-limit refused and counted; and the move of sibling-line address screening from the blocklist to a fail-closed allowlist.
- The preemption item stays [~].

## Work Implemented
- `README.md`: status paragraph to 2026-12-10; the not-built list (qcow2 appliance is built, ISO is not; HA items still open; topology hiding).
- `docs/ARCHITECTURE.md`, `docs/NETWORK.md`: keepalived/VRRP replaced by the HA service `osbc-ha`.
- `docs/PARITY-MATRIX.md`: HA rows and 15 other rows set by real state.
- `docs/ROADMAP.md`: topology hiding lines and the decision; the M4.6 line (the `ha.sessions.unwritable` alarm is done); the VRRP decision marked superseded; the two planned decisions.
- `docs/EMERGENCY.md`: the three decisions next to the limits they change.
- `docs/KAMAILIO-BUILD.md` checked: it does not mention keepalived, no change.
- Documentation only; no code changed.

## Testing Needed
- `make lint` and `go test ./internal/configdoc/... ./packaging/...` pass.
- Read the changed paragraphs against the code (`internal/ha`, `internal/render`) for accuracy.
