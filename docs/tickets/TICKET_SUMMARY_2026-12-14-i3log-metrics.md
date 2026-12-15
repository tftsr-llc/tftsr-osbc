# i3 logging metrics

## Description
The i3 logging service's counts were in its status file and alarms only. They are now in the management service's metrics (Prometheus, InfluxDB, OTLP).

## Acceptance Criteria
- With `i3_logging`, `osbc_i3log_*` metrics show intake, spool and per-server delivery.
- With a status that is missing or stale, only `osbc_i3log_up 0`. Without the section, none.
- No label carries anything of a call.

## Work Implemented
- `internal/api/i3metrics.go`; rows in docs/MONITORING.md; tests.

## Testing Needed
- Scrape a node with `i3_logging` configured against a Logging Service.
