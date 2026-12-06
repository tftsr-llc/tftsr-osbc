# Shutdown wait of the local server and the sender's hold through an unknown role (M4.5 follow-ups)

## Description
Two edges of the replication. A stop of `osbc-api` returned while a handler (a change being applied for the active node) was still running, and the process could be cut off in the middle. And a status of the HA service that was not current for a few seconds made the sender forget what the standby holds, its back-off and how long the standby had been behind.

## Acceptance Criteria
- `LocalServer.Serve`, when stopped, waits for a running handler up to `ShutdownWait` (default 30 s), then returns and says in the log that one is left.
- A role that is unknown (status error or "unknown") for less than 30 s (`HoldUnknown`) changes nothing in the sender: no pushes, no reset, no change to the alarms. Longer, or a role that is known and not active, resets it as before.

## Work Implemented
- `internal/ha/local.go`: handlers counted, `waitHandlers`, `ShutdownWait`.
- `internal/replica/sender.go`: `HoldUnknown`, `unknownSince`.
- Tests in `internal/ha/local_test.go`, `internal/replica/alarms_test.go`; docs.

## Testing Needed
- Unit tests (done), `make lint`, `make integration`; live (M4.7): stop `osbc-api` on a standby while an apply runs.
