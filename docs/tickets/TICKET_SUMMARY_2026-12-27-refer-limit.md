# REFER transfers and the call limits

## Description

Owner decision of 2026-12-27: a 911 transfer may go over a limit only when it is both a `REFER` and a FIPS code; without both, the limit holds.
The ESInet holds a call only until the PSAP answers; a call goes back to it only by such a `REFER`. The code was checked against this.

## Acceptance Criteria

- A `REFER` with a FIPS code from the 911 center is never refused by a call limit.
- A transfer call goes over a limit only for a 911 center's `REFER` with a listed code.
- An `INVITE` with such a code and no `REFER`, an attended transfer, and a `REFER` from a trunk that is no 911 center stay bound by the limits.

## Work Implemented

- No change of behaviour: the code agrees with the rule, with FIPS codes being those in the 911 center's `transfer_codes`.
- Unit tests in `internal/render/refer_limit_test.go`, each seen to fail when the behaviour it covers is weakened.
- Live tests in `internal/render/refer_integration_test.go` and probe scenarios `limit-fips` and `limit-plain` in `test/siprobe/refer.go`.
- A table of the transfer paths in `docs/design/refer.md`.

## Testing Needed

- `make integration`: the new live tests were written, compiled and linted, and have not been run.
- With `refer_to: "sbc"`, a FIPS code that is not in `transfer_codes` is bound by the limits. Owner to confirm that listing the codes is wanted.
- No live test with a real PSAP or ESInet.
