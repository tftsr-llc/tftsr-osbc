# Signalling shared memory alarms

## Description

The dialogs, transactions and tables of the signalling service live in its shared memory; at 100% calls fail. Nothing warned before that.

## Acceptance Criteria

- `signalling.memory.high` (major) at 80% and `signalling.memory.critical` (critical) at 90% of `shmem:total_size`, ended below 75% and 85%.
- A reading that cannot be made, or makes no sense (zero total, more used than the total), raises nothing and ends nothing.
- The figures parse from the output of the real signalling service.

## Work Implemented

- `internal/sigstatus`: `shmem` / `ParseShmem` (`kamcmd stats.get_statistics shmem:`), `Status.Shmem`.
- `internal/api/alarmsig.go`, `internal/alarm/alarm.go`, `docs/ALARMS.md`: the two alarms with hysteresis.
- Live test against real Kamailio.
- Not done: worker load (Kamailio keeps no busy count); the 503 alarm is the symptom to watch.

## Testing Needed

- `go test -race ./...`, `make lint`, `make integration`.
- On an SBC under a call load: the alarm rises with the memory and ends when calls end.
