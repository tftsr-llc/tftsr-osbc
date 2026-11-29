# OSBC: audit log rotation, chained segments and signed-base pruning

## Description
The audit log was one file that grew with every event and was verified whole. It now rotates into chained segments, can be pruned
without losing the ability to detect truncation, and the status route says when rotation fails.

## Acceptance Criteria
- At the segment limit (default 32 MiB, minimum 1 KiB, cannot be switched off) the active file becomes a segment atomically; `audit.log` always exists; a crash in the middle is repaired at the next open.
- The chain runs across segments; a changed, removed, reordered, renamed, emptied, truncated or link segment, and a missing base, fail verification and the opening for append.
- Verifying while the service rotates gives no false alarm (race tested).
- A rotation that fails never fails an event, is reported by `RotateError` and `GET /v1/status` (`audit_rotation_failing`), and retries on the next event.
- `osbc-audit prune -keep N -yes` (service stopped, log verified first, `-yes` required) writes a signed base, then removes the oldest segments; a crash in between leaves a log that verifies and is cleaned at the next open; anchors on the newest removed record still find the log.
- `osbc-audit segments` lists the segments.

## Work Implemented
`internal/audit/segments.go` (rotation, segment listing, base, `verifyAll`, `Prune`), changes in `audit.go` (open, append, verification, anchors), `cmd/osbc-audit` (`segments`, `prune`), `internal/api` (status flag), docs (API, OPERATIONS, ROADMAP), tests in `segments_test.go`, `cmd/osbc-audit/main_test.go`, `internal/api/config_test.go`.

## Testing Needed
`make test lint`, the full live suite. Open: forwarding to a remote collector, automatic retention by age or size, an automatically kept anchor.
