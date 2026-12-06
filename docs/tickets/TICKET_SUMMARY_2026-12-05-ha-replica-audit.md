# Audit records for configuration taken from the active node (M4.5 follow-up)

## Description
A standby that takes a configuration from the active node changed what runs without any trace in the audit log. It now records it.

## Acceptance Criteria
- A version that runs after `ApplyStaged` leaves `config.replica.applied` (shared digest, version number), actor `system`.
- A version that could not be made to run leaves `config.replica.failed` (error result) and one whose outcome is unknown `config.replica.uncertain`, with a printable one-line reason of at most 256 bytes: once for each digest and reason, and at most one a minute, the number left untold in `suppressed`. A version that runs but whose record could not be saved is `config.replica.applied` with `state_saved=false`.
- A busy node (a change being applied, a pending one, a conflict) and a repeat of what already runs leave nothing.
- A staged offer alone leaves nothing.

## Work Implemented
- `internal/cfgstore/replica.go`: events after the commit of `ApplyStaged`; `tellReplicaFailed` with the once-per-reason rule; `store.go` field.
- `internal/api/configroutes.go`: `configEventResult` maps `replica.failed` to an error record.
- Docs: `docs/API.md`, `docs/ROADMAP.md`.

## Testing Needed
- Unit tests (done), `make lint`, `make integration`; live two-node check in M4.7.
