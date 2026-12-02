# Persistent alarm engine, first slice

## Description
The roadmap asks for a persistent alarm engine with a must-alert catalogue and delivery. This slice builds the engine, the catalogue, the operator surface (API, CLI, status) and the syslog channel, and wires the alarms the management service can decide itself: the license and its clock and time sources, and the audit log's forwarding and rotation.

## Acceptance Criteria
- Alarms come from a closed catalogue; each is raised while its condition is true and cleared when it is not; the state survives a restart; a damaged or unreadable-by-others state file stops the service instead of being ignored.
- An operator or administrator can acknowledge an active alarm (audited, with who and when); a viewer can see alarms.
- Critical alarms are delivered again every 24 hours while active; every raise, repeat, acknowledgement and clear is an event kept until delivered (bounded), over syslog/TLS (RFC 5424 in RFC 5425 frames) to the audit collector; a failing channel raises its own alarm.
- The manual lists exactly the catalogue (a test fails otherwise).

## Work Implemented
- `internal/alarm`: engine, catalogue, persistence, `Sync`, `Tick`, syslog channel, delivery runner.
- `internal/api/alarms.go`: `GET /v1/alarms`, `POST /v1/alarms/{seq}/ack`, status counts, `AlarmConditions`/`SyncAlarms`; permission `alarms.ack` (operator, admin).
- `internal/cli`: `show alarms [HISTORY]`, `alarm ack NUMBER`, a status line.
- `cmd/osbc-api`: engine in the state directory, 30 s sync, delivery goroutine.
- Docs: `docs/ALARMS.md`, API.md, CLI.md, ROADMAP.md.

## Testing Needed
- `go test ./...`, `make lint`, `make integration`.
- On a test SBC with a collector: expire the license into grace and see `license.grace` in `show alarms` and at the collector; `alarm ack 1` as an operator; restart `osbc-api` and see the alarm is still active.
