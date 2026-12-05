# Alarm state replication (M4.6a)

## Description
After a failover the new active node must keep what the operator did to the alarms: an acknowledged alarm stays acknowledged and the alarm numbers go on from where the old active node was.

## Acceptance Criteria
- The active node of a pair tells the standby the acknowledgements of its active alarms and its next alarm number, after the configuration push, when they change and every 5 minutes.
- The standby takes the state whole or refuses it whole; a refusal says why to the active node; host details stay in the standby's log.
- An alarm that is active, or raised later, with a held acknowledgement is acknowledged by the same person and time; a local acknowledgement is never undone.
- The next number never goes down, survives a restart, and a peer cannot move it more than 2^32.
- Only a node that is the standby takes it.
- A failed send is retried and raises no alarm of its own.

## Work Implemented
- `internal/alarm/replica.go`: `ReplicaState`, `AckNote`, `Engine.Replica`, `Engine.Adopt`; `Raise` consults the held acknowledgements.
- `internal/replica/sender.go`: op `alarms` after the configuration step (`pushAlarms`).
- `internal/cfgstore/replica.go`: op `alarms` in `ReplicaHandler`, `SetAlarmAdopter`, standby gate.
- `cmd/osbc-api`: strict decoding (`adoptAlarmState`), wiring; the alarm engine is opened before the replication starts.
- Docs: `docs/HA-REPLICATION.md`, `docs/ROADMAP.md`.

## Testing Needed
- Unit tests of all four packages (done); `make lint`; `make integration`.
- Live (M4.7): acknowledge an alarm on the active node, fail over, check it is still acknowledged and numbering continues.
