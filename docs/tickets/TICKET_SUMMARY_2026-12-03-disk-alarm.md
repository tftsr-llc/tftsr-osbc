# Disk space alarms

## Description

A full state directory stops the audit log, the alarms, the users and the configuration. Nothing warned before that.

## Acceptance Criteria

- `disk.high` (major) at 85% and `disk.critical` (critical) at 95%, ended below 80% and 90%, one alarm for each of the watched filesystems (`state`, `log`), read as `df` does.
- A filesystem that cannot be read keeps its alarm; the level survives a restart of the service; the detail does not change while the figure does not.

## Work Implemented

- `internal/api/diskalarm.go` (tracker, `realStatfs`, seed), `Deps.DiskPaths`, `SyncAlarms`, the catalogue, `docs/ALARMS.md`, the wiring in `osbc-api`.
- Tests: levels and hysteresis, two filesystems, an unreadable one, the engine accepts the alarms, the real filesystem is read.

## Testing Needed

- `go test -race ./...`, `make lint`.
- On an SBC: fill the filesystem of `/var/lib/osbc` past 85%: `disk.high` within a minute; free it: the alarm ends.

## Security review

Fixed: the use is worked out in blocks with a guard (a free count above the total wrapped to a false critical alarm), rounded up like `df`; a detail that names the limit and not the use (no write to a nearly full disk at each point); an unreadable filesystem is logged once and its alarm ends after half an hour of failures; the tracker is set up once in `New` with a fake reading for tests, the names are checked against the engine's key rule at start; size in units; tests through `SyncAlarms`, a restart, boundaries and the underflow. Documented: the alarm engine's own state is in the filesystem that may be full, read-only image filesystems, a hung network filesystem has no timeout.
