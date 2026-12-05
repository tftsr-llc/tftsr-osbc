# The management service raises the HA alarms (M4)

## Description
The HA service (`osbc-ha`) publishes the alarm conditions of its node in a status file; the management service (`osbc-api`) reads it and raises and clears the `ha.*` alarms, as it does for the signalling service. A status that is old, missing or not right is never taken for "no conditions": it is the alarm `ha.status.unknown`.

## Acceptance Criteria
- `ha.ReadStatus` reads one JSON object of the form the service writes, from a plain file only its owner can write (a link is not followed, a pipe is not waited for), at most 1 MiB, with a time and a list of conditions, not older than a minute and not from the future (a minute of skew), at most 64 conditions with only the ids of the HA alarms and bounded key and detail; anything else is an error.
- The alarms of the status are raised and cleared (`ha.peer.lost`, `ha.path.lost`, `ha.gateway.lost`, `ha.failover`, `ha.split.brain`, `ha.fence.hold`, `ha.fence.failed`, `ha.release.failed`).
- When the status is not current, the alarms already raised stay (it does not say they are over) and `ha.status.unknown` is raised; it ends when the status is current.
- A node whose running configuration has no `ha` section has none of these alarms, and an old file there raises nothing.
- `osbc-api -ha-status-file` (default `/run/osbc-ha/status.json`).

## Work Implemented
`internal/ha/status_read.go` (`ReadStatus`, `IsHAAlarm`, `ManagedIDs`), `ha.status.unknown` in the catalogue and `docs/ALARMS.md`, `Deps.HA` and `haConditions` in `internal/api`, `haStatus` in `cmd/osbc-api`. Tests first: the file the service writes is the file the reader reads; every refusal; the alarm lifecycle (raised, stale keeps them and adds the unknown, back, cleared, not in a pair).

## Testing Needed
Security review (a user of its own writes this file). The live failover test will show the alarms in a running pair.

## Security review (round 1)
Fixed: the reader took keys the alarm engine refuses (one such condition would make every sync fail) and up to 64 distinct keys (churn of raised and cleared alarms): the key must be the one the node uses (`ha`), which also caps the alarms at eight; the error texts that quote the file are cut (a hostile file could fill the log); the file may be 128 KiB, not 1 MiB; the skew allowed for a time in the future is 5 s (a named constant), not a minute. Open and noted: the owner of the file and the directory above it are not checked (as in `sigstatus.Read`; `/run/osbc-ha` is the service user's, made by tmpfiles); removing the `ha` section while osbc-ha still runs hides its alarms (removing it should stop the service: a packaging step).
