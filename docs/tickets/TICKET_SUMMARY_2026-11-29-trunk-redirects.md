# OSBC: a trunk's 3xx redirect no longer reaches the caller

## Description

When a trunk answered a call with a 3xx redirect, the SBC relayed it to the caller with the Contact the trunk chose: the caller (or a
phone that follows redirects) could be sent to any address, around the SBC and its routing. No test covered it. Each trunk now has a
`redirects` policy: `block` (the default) or `pass`.

## Acceptance Criteria

- With `block` (default), a 3xx answer to the call's first INVITE becomes `502 Bad Gateway` with no Contact; the call's slot, media session
  and `max_calls` place are released.
- A 3xx to a later request in the call (re-INVITE, UPDATE) keeps its status but loses `Contact`, `Diversion` and `History-Info`.
- With `pass` the redirect is relayed unchanged.
- The block fails closed: with no passing trunk there is no condition on the trunk at all.
- A refused redirect is logged (shared log budget) with the trunk's address, and a `t_reply` failure is logged.
- `redirects` accepts only `""`, `block`, `pass`. REFER stays refused (405).

## Work Implemented

- `internal/config` (`Redirects`, `RedirectPolicy`, validation), `internal/render` (`blockRedirects`, the check at the end of
  `failure_route[MEDIA_FAIL]`, the header strip in `onreply_route[MEDIA_REPLY]`).
- Tests: config, render (conditions, ordering after the cleanup, fail-closed, the strip, the logged failure), live scenarios `redirect` and
  `redirect-reinvite` (blocked by default, passed on request) and a check that a blocked redirect frees its place under `max_calls`.
- Security review: four findings fixed (in-dialog 3xx, wrong source in the log, fail-open condition, unchecked `t_reply`).
- Pitfall note in the vault; docs `docs/CONFIG.md`, `docs/ROADMAP.md`.

## Testing Needed

- `make test lint` and `go test -count=1 -timeout 90m -tags integration ./...` (about 27 minutes).
- With a real carrier or PBX that redirects (a 302 to a backup number): decide whether the trunk needs `pass` and what the caller then sees.
- Open (`docs/ROADMAP.md`): `handle` (the SBC follows a redirect itself to a routable target), the REFER policy with a signed token.
