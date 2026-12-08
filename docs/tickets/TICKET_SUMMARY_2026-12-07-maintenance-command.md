# M4.8c: quiesce, status and cancel in the API and CLI

## Description

The operator command of maintenance for a single SBC ([MAINTENANCE.md](../MAINTENANCE.md)), on top of the helper of M4.8b.

## Acceptance Criteria

- An administrator quiesces with the default 503 or a chosen safe code, and cancels, from the CLI and the API; every role sees the state.
- Both are audited, and so is the drain.
- A critical alarm stands while the SBC is quiesced.
- A node of a pair is refused.

## Work Implemented

- `internal/api/maintenance.go`: three routes, the permission `maintenance.manage`, one request at a time, the alarm `maintenance.quiesced`, the `maintenance.drained` record.
- `cmd/osbc-api`: `-maint-spool`, `-maint-record`; the unit may write the spool.
- The CLI commands come from the API document (`api maintenance ...`).
- Also fixed, met while testing: the HA relay made its local socket before it listened for its peer, which made `TestRelayCarriesARequestToThePeersManagementServiceAndBack` fail now and then.

## Testing Needed

- `make integration` (whole suite).
- Not run on a real host: the whole chain from the API through the path unit to the helper under systemd. A lab run on a single SBC is the next check.
- Security review (authorization, concurrency, timeouts and the relay change found sound). Fixed: a cancel the service did not confirm cleared the alarm; an unreadable record meant the alarm was never raised, even with the service saying it refused; a cancel was blocked by an audit log that could not take records and by the write limit; users who must change their password could read the state; helper errors went out raw; a done request could be reported as failed.
- Second round, on the fixes: nothing of Medium or higher. Low, left: a cancel has no rate limit, so an admin can keep a quiesce waiting by cancelling continuously (it never keeps calls refused).
- Left for the owner: an admin's API tokens hold `maintenance.manage` like their sessions (needed to script maintenance; a token can then refuse emergency calls).
- Left: the alarm is raised by the 30 s round, not by the request itself.
