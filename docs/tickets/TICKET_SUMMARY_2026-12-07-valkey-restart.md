# Restart the session database when its file changes

## Description
The per-node Valkey database reads `valkey.conf` only when it starts. After the password was added, a re-keyed pair (or a changed link address) left the running database on the old settings until someone restarted it by hand: the relay, which uses the new password, would be refused.

## Acceptance Criteria
- An apply that installs another `valkey.conf` on a pair that was already set up restarts the database.
- An apply that changes nothing does not restart it (a restart empties the sessions the peer's relay keeps there).
- The restart on a changed link address still happens.

## Work Implemented
- `internal/cfgstore/ha_apply.go`: a hash of the file the database last started on is kept (`/var/lib/osbc-apply/valkey.conf.sha256`); the database is restarted when the installed file differs (so a restart missed because an earlier step failed is done by the next apply), and the old link-address comparison is gone (the file holds the address).
- `internal/cfgstore/ha_apply_test.go`: restart on change and not otherwise; a restart missed in one apply is done by the next; a failed restart is not noted.
- `docs/HA-REPLICATION.md`, `docs/ROADMAP.md`.

## Testing Needed
- `go test ./internal/cfgstore`, `make lint`; CI. (No integration package covers the applier.)
- Live on the lab pair: both relays reconnect after a restart of the database, and ten calls survive a power-off of the active node afterwards.
