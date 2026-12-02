# OTLP channel: alarm events as logs, metrics as OTLP metrics

## Description
Sites that run an OpenTelemetry collector can receive the SBC's alarms and metrics through it. A channel of type `otlp` posts OTLP/HTTP in its JSON encoding over HTTPS.

## Acceptance Criteria
- Each alarm event is one log record (severity mapped to OpenTelemetry's numbers; cleared and acknowledged are INFO; 64-bit numbers as strings), at `<url>/v1/logs`; a path prefix in the URL is kept.
- With `metrics_every_seconds` the metrics of the SBC go to `<url>/v1/metrics` as gauges and cumulative monotonic sums.
- https only, the server's certificate checked, no redirects, no proxy, a token from a file only its owner can read (token68 characters only); 400, 413 and 422 are refusals of the event (skipped after three tries as for the other channels), anything else is retried.

## Work Implemented
- `internal/alarm/otlp.go` (the channel), `channels.go` (type `otlp`, `MetricsFormat`, the build version passed to the resource).
- `internal/api/metrics.go`: `OTLPMetrics`; `cmd/osbc-api`: the metrics pusher picks the format of its channel.
- `docs/ALARMS.md`, `docs/MONITORING.md`, `docs/ROADMAP.md`.

## Testing Needed
- `go test ./...`, `make lint`, `make integration`.
- With an OpenTelemetry collector (`otlp` receiver, HTTP): raise an alarm and see the log record; with `metrics_every_seconds: 60` see `osbc_up` and the other metrics.
