# InfluxDB channel: alarm events and metrics

## Description
Operators who keep their time series in InfluxDB can now have the SBC write them there: the alarm events as they happen and, if asked, the metrics of the SBC at a set interval.

## Acceptance Criteria
- A channel of type `influxdb` (https only, `org`, `bucket`, a token read from a file only its owner can read, the server's certificate checked, no redirects, no proxy) writes each alarm event as a point of line protocol.
- With `metrics_every_seconds` (10 to 3600) it writes every metric of `GET /v1/metrics` as a point; a failure to do so is reported once when it starts and once when it ends.
- Line protocol is escaped so that nothing can end a line or an element; fields of other channel types and a bad interval are refused.

## Work Implemented
- `internal/alarm/influx.go` (the channel, `InfluxLine`), `channels.go` (type `influxdb`, `metrics_every_seconds`), `webhook.go` (a shared HTTP client).
- `internal/api/metrics.go`: the metrics collected once, written as the exposition format or as line protocol (`InfluxMetrics`).
- `cmd/osbc-api`: a pusher for each channel that asked for metrics.
- `docs/ALARMS.md`, `docs/MONITORING.md`, `docs/ROADMAP.md`.

## Testing Needed
- `go test ./...`, `make lint`, `make integration`.
- With an InfluxDB 2 server: a channel with `metrics_every_seconds: 30`; see `osbc_up` points arrive, and an `osbc_alarm_event` point when an alarm is raised.
