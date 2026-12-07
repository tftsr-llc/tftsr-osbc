# Tests: the service tests wait long enough on a slow runner

## Description

`ci / go` failed in `TestServeForwardsTheAuditLogToACollectorAndReportsIt` with "the service did not start: listening on 127.0.0.1:40499": the service had started, just after the test's 15 seconds.

## Acceptance Criteria

- A slow but healthy runner does not fail these tests.

## Work Implemented

- One named limit of 2 minutes (`patience`) for the waits and request timeouts of `cmd/osbc-api` and `cmd/osbc-apply` (they were 10 to 30 seconds), and a check in `internal/hygiene` that keeps numbers of seconds out of them. A limit is reached only when something is broken.
- Not addressed: why the runner is this slow, and limits in other packages that have not failed.

## Testing Needed

- `ci / go`. Test code only, so the integration suite is not affected.
