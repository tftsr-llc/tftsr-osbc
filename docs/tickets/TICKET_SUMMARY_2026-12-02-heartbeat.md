# Dead-man heartbeat to every alarm channel

## Description
A channel that only receives critical alarms is not used for days, so a broken endpoint is found when it is needed. A silent SBC also cannot alarm about itself. A heartbeat sent to every channel at a fixed interval, whatever the channel's severity floor, solves both.

## Acceptance Criteria
- `heartbeat_seconds` (30 to 86400; 0 or absent is none) at the top of the channels file, overridable per channel (0 turns it off); anything else is refused.
- Every channel gets the heartbeat, also those with a `min_severity`; the heartbeat is an event of the kind `heartbeat` that is not an alarm: not queued, numbered, kept or repeated.
- It is delivered in each channel's own format (syslog, webhook, InfluxDB, OTLP, SNMPv3 trap/inform number 5 and a MIB entry).
- Two misses in a row raise `alarm.delivery.failing` for `<channel>:heartbeat`; the first success clears it; a stop of the service is not a miss.
- Alarm delivery and the heartbeat share a channel's connection one at a time.

## Work Implemented
- `internal/alarm/heartbeat.go` (event, shared lock, the runner), `channels.go` (settings, the sink wrapping), format cases in syslog/otlp/snmp, `docs/OSBC-ALARM-MIB.txt`, `cmd/osbc-api/main.go`, docs.

## Testing Needed
- `go test -race ./...`, `make lint`, `make integration`.
- With a real receiver: set `heartbeat_seconds`, see the heartbeats arrive on a channel with `min_severity: critical`; block the receiver and see the alarm after two misses.
