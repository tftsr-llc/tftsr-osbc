# Ticket summary: fix a flaky HA session-probe test (and the loop behind it)

## Description
`TestTheLoopRaisesAfterThreeFailuresInARowAndClearsAtTheFirstSuccess` panicked in CI (index out of range) on an unrelated docs-only PR. `keepSessions` waits on a ticker and the stop signal with `select`, which picks at random when both are ready, so after a stop it could start one more probe.

## Acceptance Criteria
- A stop that arrives with a tick waiting starts no further probe.
- The old test no longer panics under repetition and CPU contention.

## Work Implemented
- `internal/ha/sessprobe.go`: `keepSessions` checks the context again after the `select` and returns before probing.
- `internal/ha/sessprobe_test.go`: `TestAStopWithATickWaitingStartsNoFurtherProbe` (60 runs per test; failed before the fix with "2 probes, want 1").

## Testing Needed
- `go test -race -count=300 -run 'TestAStopWithATick|TestTheLoopRaisesAfterThree' ./internal/ha/`
- `go test -race -tags integration ./internal/ha/...`
