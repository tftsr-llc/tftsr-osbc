# Raise the `make integration` test timeout

## Description
`make integration` runs the real-stack suite in `internal/render` with `go test -timeout 40m`. The suite has grown (353 tests, each starting a real Kamailio/RTPEngine container) and now takes about 38 minutes on a quiet machine. Two consecutive runs panicked with "test timed out after 40m0s" while every finished test had passed.

## Acceptance Criteria
- `make integration` completes a full run without the timeout firing on the current suite.
- The timeout still bounds a hung run.

## Work Implemented
`Makefile`: `-timeout 40m` is now `-timeout 90m`.

## Testing Needed
`make -n integration` shows the new flag. A full `make integration` (the same suite passed in 2259 s with `-timeout 100m`, 353 PASS, 0 FAIL).
