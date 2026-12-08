# Monitoring: Prometheus and Grafana

The management service exposes the state of the SBC as Prometheus metrics at `GET /v1/metrics` (text exposition format 0.0.4). It needs the same
permission as the status (`status.read`: a viewer, an operator or an administrator, or an API token with one of those roles) and is served only over
the management plane's TLS, from the networks of its access list. Only what the service knows is in it: a source that is missing (no published
status, a table that could not be read) leaves its metrics out, it is never shown as zeros.

## Scrape it

Make an API token for the scraper (`token create prometheus viewer 8760`), keep it in a file only the scraper reads, and give Prometheus the
management plane's CA:

```yaml
scrape_configs:
  - job_name: osbc
    scheme: https
    metrics_path: /v1/metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/osbc.token
    tls_config:
      ca_file: /etc/prometheus/osbc-ca.pem
      server_name: sbc.example.com
    static_configs:
      - targets: ["sbc.example.com:8443"]
```

## The metrics

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `osbc_up` | gauge | | 1 while the management service answers |
| `osbc_build_info` | gauge | `version` | the version of the build (always 1) |
| `osbc_alarms_active` | gauge | `severity` | active alarms by severity |
| `osbc_alarms_unacknowledged` | gauge | | active alarms nobody has acknowledged |
| `osbc_alarm_active` | gauge | `id`, `key`, `severity` | one series for each active alarm ([ALARMS.md](ALARMS.md)) |
| `osbc_alarm_events_pending` | gauge | | alarm events kept for the delivery channels |
| `osbc_alarm_events_dropped_total` | counter | | events the slowest channel lost because the queue was full |
| `osbc_alarm_events_rejected_total` | counter | `channel` | events a channel skipped because its server refused them for good (only once there was one) |
| `osbc_license_state` | gauge | `state` | the state of the license (1 for the current one) |
| `osbc_license_sessions_max` | gauge | | sessions the license allows (0 with unlimited) |
| `osbc_license_sessions_unlimited` | gauge | | 1 with unlimited sessions |
| `osbc_license_expires_timestamp_seconds` | gauge | | when the license expires (when it does) |
| `osbc_license_grace_ends_timestamp_seconds` | gauge | | when the grace period ends (while there is one) |
| `osbc_audit_forward_acked` | gauge | | the newest audit record sent to the collector |
| `osbc_audit_forward_head` | gauge | | the newest audit record |
| `osbc_audit_forward_connected` | gauge | | 1 while the collector is connected |
| `osbc_audit_forward_failing` | gauge | | 1 while forwarding fails |
| `osbc_signalling_status_available` | gauge | | 1 while the published state of the signalling service is current |
| `osbc_signalling_status_age_seconds` | gauge | | the age of that state |
| `osbc_signalling_up` | gauge | | 1 while the signalling service runs |
| `osbc_signalling_restarts_total` | counter | | restarts systemd made of the signalling service |
| `osbc_media_relay_up` | gauge | | 1 while the media relay of this host runs (only when there is one) |
| `osbc_signalling_counters_available` | gauge | | 1 while the counters could be read |
| `osbc_signalling_events_total` | counter | `kind` | counters of the signalling service: `cac_refused`, `license_refused`, `license_refused_emergency`, `cps_refused`, `rate_refused_source`, `rate_refused_global`, `tls_gate_refused`, `cac_refused_emergency`, `emergency_refused_cap`, `emergency_refused_source`, `tls_gate_refused_emergency` (refusals of emergency calls) and `emergency_admitted` (emergency calls let through: not a fault) and the like; they restart from zero with the service |
| `osbc_tls_trunk_addresses_verified` | gauge | `trunk` | addresses of a TLS trunk that showed a certificate naming it (0: none) |

## InfluxDB

An `influxdb` channel in the alarm channels file ([ALARMS.md](ALARMS.md)) writes the alarm events, and with `metrics_every_seconds` the metrics above,
to an InfluxDB 2 server over HTTPS (the write API, a token read from a file, the server's certificate checked): the same metrics as points, one
for each series, named as in the table, with their labels and `host` as tags and the number as the field `value`. Telegraf is not needed. Grafana
can read the same data from InfluxDB (Flux: `from(bucket: "osbc") |> range(start: -6h) |> filter(fn: (r) => r._measurement == "osbc_alarms_active")`).

## OpenTelemetry (OTLP)

An `otlp` channel in the alarm channels file sends the alarm events as log records and, with `metrics_every_seconds`, the same metrics as OTLP
metrics (gauges, and cumulative monotonic sums for the counters) to a collector's OTLP/HTTP endpoint over HTTPS, in the JSON encoding, with an optional
bearer token. Point a collector's `otlp` receiver (HTTP, port 4318) at it and export from there to whatever you use.

## Alert rules (examples)

```yaml
groups:
  - name: osbc
    rules:
      - alert: OsbcCriticalAlarm
        expr: sum(osbc_alarms_active{severity="critical"}) > 0
        labels: {severity: page}
      - alert: OsbcSignallingDown
        expr: min(osbc_signalling_up) == 0
        for: 1m
        labels: {severity: page}
      - alert: OsbcMetricsMissing
        expr: absent(osbc_up)
        for: 2m
        labels: {severity: page}
      - alert: OsbcTLSTrunkNoVerifiedAddress
        expr: osbc_tls_trunk_addresses_verified == 0
        for: 2m
        labels: {severity: ticket}
      - alert: OsbcEmergencyCallRefused
        expr: sum(increase(osbc_signalling_events_total{kind=~"cac_refused_emergency|license_refused_emergency|emergency_refused_cap|emergency_refused_source|tls_gate_refused_emergency"}[10m])) > 0
        labels: {severity: page}
```

## Grafana

Import `docs/grafana/osbc-dashboard.json` (Dashboards, Import) and pick the Prometheus data source that scrapes the SBC. It shows the alarms
(counts, the active ones, by severity), the state of the signalling service and the media relay, the refused calls, the verified addresses of the
TLS trunks, restarts, the audit forwarding lag, the license and the state of the alarm queue. A test keeps it to the metrics the service exposes.
