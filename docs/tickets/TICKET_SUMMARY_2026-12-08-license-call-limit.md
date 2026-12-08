# The license's number of calls is enforced

## Description
`docs/LICENSING.md` described a limit on concurrent calls; nothing enforced it.

## Acceptance Criteria
- No more calls are held than the license allows; emergency calls count and are refused too (owner decision, 2026-12-08).
- A license installed or expired takes effect without a configuration change.
- Refusals are counted and raise alarms.

## Work Implemented
- Every call is in the dialog profile `licensed`; over the number: 503, `license_refused` / `license_refused_emergency`.
- The number is rendered into the configuration and pushed by `osbc-license publish` to the running service (`htable` `lic`); the signalling service's start pushes the published number (`osbc-license push`).
- Alarms `invite.refused` and `emergency.refused`, the monitoring example alert, docs.

**Upgrading:** a host without a valid license holds 5 calls from the first apply after this release. Install the license **before** upgrading a host that carries traffic.

## Security review
Found in review and fixed before merge: the publisher dialled the control socket's address with its `unix:` prefix, so no push ever arrived; the start of the signalling service could not have pushed in time. Now tested with the real program against a running SBC; replicated calls are checked to count on the other node of a pair.
The start hook is bounded to 10 s (a longer one could have had a running service stopped by the start timeout), runs as the service's user, and only on the first instance.
Accepted: a push at a start can briefly overwrite a newer number, until the next publishing; the publisher's group gives it the whole control socket; a license that cannot be read holds 5 calls within five minutes.

## Testing Needed
- On a booted SBC: `osbc-license publish`, then `kamcmd htable.get lic cap` shows the license's number; install and remove a license and watch it follow.
- On a pair: after a takeover the new active node counts the calls it took over.
