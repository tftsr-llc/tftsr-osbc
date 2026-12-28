# REFER transfers and the call limits

## Description

Owner decisions of 2026-12-27: a 911 transfer may go over a limit only when it is both a `REFER` and a FIPS code; a county FIPS code is recognised
by its form; the number of `REFER`s of one call is configurable.

## Acceptance Criteria

- A `REFER` with a FIPS code from the 911 center is never refused by a call limit.
- A transfer call goes over a limit only for a 911 center's `REFER` on an emergency call naming a county FIPS code or a listed code.
- An `INVITE` with such a code and no `REFER`, an attended transfer, a call that is no emergency call and a `REFER` from a trunk that is no 911
  center stay bound by the limits.
- `security.limits.max_refers_per_call`: default 10, 1 to 100, in the API, CLI and web editor; unset renders as before.
- Rate limits of recognised transfer calls are unchanged.

## Work Implemented

- County FIPS codes (state or territory from the Census list, county not 000) count without being listed; `transfer_codes` stays for other forms.
- The new setting, in the schema, `docs/CONFIG.md` and the export format (`v1_full_before_refers.json` keeps the older document importable).
- Unit tests (`internal/render/refer_limit_test.go`, `internal/config/refer_test.go`) and live tests (`refer_integration_test.go`).
- `docs/design/refer.md`: the transfer paths, which codes count and what that opens.

- The `REFER`s of one call are checked against the cap and counted under one lock, so several sent back to back cannot pass it.

## Behaviour change on upgrade

A `psap` trunk with `refer_to: "sbc"`: a transfer to a county FIPS code on an emergency call now goes over a license or trunk limit without being
listed in `transfer_codes`. Trunks that leave `refer_to` out are not affected.

## Testing Needed

- `make integration`: the new live tests were written, compiled and linted, and have not been run.
- Check the setting in the web editor and the CLI on a host.
- No live test with a real PSAP or ESInet.
