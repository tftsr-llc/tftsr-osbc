# OSBC: a trunk can have backup addresses, with failover of the same call

## Description

A trunk had exactly one address: when it was down or refused a call with 503, the call failed. A trunk can now list `alternates`, ordered
backup addresses (UDP or TCP, IP literals). The SBC probes every address with an OPTIONS, skips one that stopped answering, and hands a call
that an address refused (408/503 before any ringing) or never answered to the next address, keeping the call's slot and media session.

## Acceptance Criteria

- `alternates` (up to 7 `{host, port}`) validate: IP literals only, not loopback or unspecified, valid port, no duplicates or the primary
  again, the listener's address family, not the SBC's own listener, not on a TLS trunk, and the trunk's own host an IP literal.
- Every address is an accepted source of its trunk (primary and alternates).
- A call goes to the first address that is up (priority order). An address is marked down after two unanswered probes (5 s apart) and up
  again after any answer (even a 404). Silence is the only miss.
- An address that gives no reply within 3 s of the INVITE, or answers 408/503 before any provisional reply, hands the same call to the
  next address, whose INVITE carries the SBC's rewritten SDP and Record-Route; the caller's hang-up reaches the address that answered.
  A call that rang, was cancelled, or has no address left is not retried; a retry that cannot be sent is cleaned up.
- No global timer changed for other trunks.

## Work Implemented

- `internal/config` (`Alternate`, `validateAlternates`, `StaticAddresses`), `internal/render/failover.go` (dispatcher list, probe route
  `DSPROBE`/`DSREPLY`/`DSMISS`/`DSSET`, the select statements), `kamailio.go` (the dispatcher module, `ALT_RURI`, the retry in
  `failure_route[MEDIA_FAIL]`, the progress flag, a per-call first-reply timer), `deploy.go` (`dispatcher.list` target).
- The module's own pings were not used: with tm loaded after dispatcher they were silently off (pitfall note written).
- Tests: config, render (unit), a live scenario `failover` with two stub trunks (primary first, 503 failover, dead primary skipped,
  primary back, OPTIONS answered with 404 still alive) and a mutation test that cuts the retry.
- Security review: five findings fixed (retry cleanup and cancelled calls, ringing calls, global timer, any probe answer is alive,
  state drift) plus the address-family and self-listener checks.

## Testing Needed

- `make test lint` and `go test -count=1 -timeout 90m -tags integration ./...` (about 27 minutes).
- On a real carrier pair: kill the primary's SIP stack and watch it go down in about 10 s and calls reach the backup; a primary that
  refuses an OPTIONS with an error stays in use.
- Open (`docs/ROADMAP.md`): weights, TLS alternates, host names and SRV, parking and homing, a counter for "no address is up", the
  probe timer shares the rtimer process, state is not kept across a restart.
