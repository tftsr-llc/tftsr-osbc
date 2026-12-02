# Prometheus metrics and the Grafana dashboard

## Description
Operators who watch the SBC with Prometheus and Grafana need the state of the SBC as metrics. The management service now serves `GET /v1/metrics` (Prometheus text format 0.0.4) and the repository carries an importable Grafana dashboard.

## Acceptance Criteria
- `GET /v1/metrics` needs `status.read` (a viewer's token will do, an auditor's not), is served over the management plane's TLS only, and is `no-store`.
- The exposition is well formed (HELP and TYPE before the samples, one series once, escaped labels). A source that is not there leaves its metrics out; a table that could not be read is not shown as zeros.
- It covers the alarms (by severity, each active one, the queue), the license, the audit forwarding, the signalling service, the media relay, the refused-call counters and the verified addresses of TLS trunks.
- The dashboard asks only for metrics that exist and the manual lists every metric (tests).

## Work Implemented
- `internal/api/metrics.go` (writer, `Text` response, route), `server.go` (writes a `Text` as it is), `openapi.go` (a `text/plain` response).
- `docs/grafana/osbc-dashboard.json`, `docs/MONITORING.md` (scrape config, metric table, alert rules), `docs/API.md`, `docs/ROADMAP.md`.
- Tests: a strict reader of the exposition format, the permissions, unknown tables, the OpenAPI document, the dashboard and the manual.

## Testing Needed
- `go test ./...`, `make lint`, `make integration`.
- With a Prometheus: scrape an SBC, import the dashboard, stop the signalling service and see the panels and `OsbcSignallingDown` change.
