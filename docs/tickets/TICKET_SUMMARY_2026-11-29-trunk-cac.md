# OSBC: call admission control per trunk, with a reserve for emergency calls

## Description

Nothing limited how many calls the SBC held to one trunk: only request rates were limited (the flood limits). A trunk can now cap its
concurrent calls (`max_calls`) and keep part of that for emergency calls (`emergency_reserved`), so a surge of ordinary calls cannot take
the places an emergency call needs. A call over the cap is refused with 503 before anything is sent to the trunk, and counted.

## Acceptance Criteria

- `max_calls` (0 to 100000) caps the calls held to a trunk at once, counted from the INVITE to the end of the call; a call over it gets 503 and
  `cac_refused` goes up.
- `emergency_reserved` (needs `max_calls` and the emergency class, at most `max_calls`) keeps that many places for emergency calls: regular
  calls are refused at `max_calls` minus the reserve, emergency calls at `max_calls` (`cac_refused_emergency`).
- A retransmission of an INVITE whose call is already admitted is not refused; the refusal log line shares the log budget.
- Separate from the flood limits. Nothing is rendered for a configuration without a cap.

## Work Implemented

- `internal/config` (`MaxCalls`, `EmergencyReserved`, validation), `internal/render/cac.go` (dialog profile per capped trunk, the check in
  the trunk's route, the counters), `kamailio.go` (`profiles_no_value`, `set_dlg_profile`, retransmission mark, the stats table also with
  caps).
- Tests: config, render, and a live scenario `cac` (two regular calls admitted, the third refused before the trunk sees it, an emergency call
  takes the reserved place, the next emergency call is refused, counters read back) with a mutation test that cuts the reserve.
- Security review: a retransmission bug and the unbudgeted log line fixed; the reserve being granted by the marker is documented.
- Docs: `docs/CONFIG.md`, `docs/ROADMAP.md`.

## Testing Needed

- `make test lint` and `go test -count=1 -timeout 90m -tags integration ./...` (about 27 minutes).
- On a real carrier: fill a trunk to its cap and watch the next call get 503 with no INVITE at the carrier; place a 911 call at the cap.
- Open (`docs/ROADMAP.md`): rate and burst, caps per group or tenant or user, an alternative route on reject, preemption of regular calls by an
  emergency call, an exact cap under parallel INVITEs, exemption of emergency calls from the license session cap.
