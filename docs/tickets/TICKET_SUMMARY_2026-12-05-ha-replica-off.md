# Alarm for a node in a pair that does not replicate (M4.5 follow-up)

## Description
A node whose HA service user is not set (or cannot be trusted) runs in a pair without replicating: it neither pushes nor takes configuration or alarm state. Nothing said so. It now raises `ha.replica.off`.

## Acceptance Criteria
- A node whose running configuration has the HA part and whose replication did not start raises `ha.replica.off` (major).
- A node that is not in a pair raises nothing.
- The alarm clears by itself when replication runs.

## Work Implemented
- `internal/alarm/alarm.go` catalogue, `docs/ALARMS.md`, `internal/replica/sender.go` (`OffID`, `IDs`).
- `cmd/osbc-api/replication.go`: `replicationOffConds`, returned when replication cannot start; `main.go` uses it when `-ha-user` is empty.

## Testing Needed
- Unit tests (done), `make lint`, `make integration`; live: start a pair node without `-ha-user` and see the alarm.
