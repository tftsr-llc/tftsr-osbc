# Alarms are raised when the alarm state cannot be written

## Description
The alarm engine rolled a raise or a clear back when its state file could not be saved, so on a full disk (the very case `disk.critical` is about) the alarm itself was lost and never delivered.

## Acceptance Criteria
- A raise, a clear and a repeat made by the service are kept in memory, shown and delivered when the state cannot be written; the failure is logged once.
- The service raises `alarm.state.unsaved` (major) while that holds; it ends when the state can be written.
- The state is written at the next sync that can write it.
- An acknowledgement (a user's action) is still refused when it cannot be kept, and is shown nowhere.

## Work Implemented
- `internal/alarm/alarm.go`: `keep()` (save, else hold in memory), `SaveError()`, `Sync` retries a pending save; `Ack` still uses `commit`. New catalogue entry `alarm.state.unsaved`.
- `internal/api/alarms.go`: the condition and its managed id.
- `docs/ALARMS.md`, tests in `internal/alarm` and `internal/api`.

## Testing Needed
- Unit: `go test -race ./internal/alarm ./internal/api`; the full `make integration`.
- Security review of the change (below).

## Security review (round 1)
Found and fixed: a host user change was marked as alarmed in the audit log although its alarm was only in memory (a restart would lose it); alarm and event numbers could repeat after a restart; the alarm detail named the state path and changed every cycle; a failure that had ended raised an alarm; the saves of the delivery cursors did not note the failure. Tests for each.

Round 2: the margin of the numbers is 4096 (it is added at every start and SNMP carries 32 bits); it covers one restart, and a second restart while the disk is still full reuses the numbers (documented in ALARMS.md; a fix needs a number kept somewhere that is not the full disk). The first failure is logged even when the log is set after the first write (the log is now set before the channels are registered), and the per-batch log lines of a failed delivery save are gone (one line per episode).
