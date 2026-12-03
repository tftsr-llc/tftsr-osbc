# Login lock and user change alarms

## Description

A password guess that locks a login, and a user made, deleted or given another role, were only lines in the audit log. They are now alarms, so a collector or an operator sees them.

## Acceptance Criteria

- `auth.locked` (minor) when a login or a change of the password is answered "locked"; it names no user and no address.
- `auth.users.changed` (major), one alarm for each change that went through: `users.create`, `users.update` (with the role), `users.delete`, `users.reset`, `tokens.create`. A refused change raises nothing; a change after an acknowledgement is a new alarm.
- Held 20 minutes after the last event, kept across a restart of the service, accepted by the alarm engine (hashed or empty keys), not lost to the audit throttle.

## Work Implemented

- `internal/api/authalarm.go` (tracker, hold, seed), the hook at the top of `Server.record`, `SyncAlarms`, the catalogue and `docs/ALARMS.md`.
- End-to-end test through the real server and alarm engine.

## Testing Needed

- `go test -race ./...`, `make lint`.
- On an SBC: five wrong passwords, then a sixth: `auth.locked`; make a user: `auth.users.changed`.

## Security review

Fixed: a second change was hidden behind an alarm that was already raised or acknowledged (each change has a key now, bounded at 32); a lock on `password.change` raised nothing; `users.reset` and `tokens.create` are takeover paths and are alarms; the role is in the detail; the lock detail keeps its start time over a restart. Documented: changes made on the host with `osbc-api users` do not pass through the service; an attacker can keep the minor lock alarm up with a lock every 20 minutes.
