# CI: time for the unit tests to finish

## Description

The `ci / go` check was cut off on healthy runs: `internal/api` reached Go's default 10-minute package limit while still making progress, and the job its 15-minute limit. Green runs had been taking 600 to 850 seconds.

## Acceptance Criteria

- A unit run that is slow but healthy is not cut off.
- The limits cannot shrink again unnoticed.

## Work Implemented

- `make test`: `-timeout 25m` for each package.
- The unit job: `timeout-minutes: 40` in `.gitea/workflows/ci.yml` (was 15) and `.github/workflows/ci.yml` (was 20).
- A check in `internal/hygiene`.
- Not addressed: why `internal/api` is slow on the runner.

## Testing Needed

- The `ci / go` check of this change. No product code changes, so the integration suite is not affected.
