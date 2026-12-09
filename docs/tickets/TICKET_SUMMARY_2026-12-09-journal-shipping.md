# Ship the system logs (the journal) to an OpenTelemetry collector

## Description

The SBC reports metrics (Prometheus, InfluxDB, OTLP), alarm events (OTLP, syslog, webhook, SNMP) and forwards its audit log, but the system logs (the systemd journal:
signalling service, media relay, management service, kernel, sshd, sudo) reached nothing, so nothing arrived in Kibana/Elasticsearch or Loki. This adds an optional journal
shipper, `osbc-logfwd`, that sends journal entries as OTLP logs (OTLP/HTTP, JSON, HTTPS only, server certificate always checked, optional bearer token and client certificate)
to an OpenTelemetry collector, which exports to Elasticsearch, Loki or anything else.

## Acceptance Criteria

- Entries are shipped as OTLP log records: time from the journal, severity from PRIORITY, body from MESSAGE, attributes unit, identifier, pid, host, transport and boot id; resource `service.name=osbc`, `host.name`.
- Messages that are bytes are shipped as text, messages over 64 KiB are cut with a marker, newlines and quotes survive.
- The saved position moves only after the collector answered 2xx; failures are retried with a delay of 1 s doubling to 60 s; memory stays bounded; a first start ships only new entries unless `from_start` is set.
- Configuration is `/etc/osbc-logfwd/logship.json` with the strict file rules (plain file, no links, not group/world writable, unknown keys refused); units are validated and passed to `journalctl` as separate arguments.
- Absent configuration: the service does not start. The service runs hardened as its own user in the group `systemd-journal`, which keeps working when the journal is readable by root and that group only.
- The TLS and token code of internal/alarm is reused, not copied; the alarm tests stay green.
- Documented: setup, the key reference, privacy, backpressure, firewall, a collector example for Elasticsearch and Loki.

## Work Implemented

- `internal/alarm/otlp.go`: `(*OTLP).SendLogs`, a minimal exported way to post a caller's logs request through the existing client.
- `internal/logfwd` (new): `config.go` (strict loader), `convert.go` (journal JSON to OTLP), `state.go` (cursor and status files, atomic, private), `fwd.go` (journalctl runner, bounded line reader, batching, retry with backoff, split-and-drop of refused entries).
- `cmd/osbc-logfwd` (new): `run` and `check` (validates the file and every file it names, no network).
- `packaging/sbc/osbc-logfwd.service`, user `osbc-logfwd` (uid 255, group `systemd-journal`), `/etc/osbc-logfwd` in tmpfiles, binary, unit and `systemctl enable` in `packaging/sbc/Containerfile`; `check-appliance.sh` checks the binary and that the unit is enabled.
- Docs: MONITORING.md (new section), README.md, ARCHITECTURE.md, OPERATIONS.md, SYSTEM-REQUIREMENTS.md, packaging/appliance/README.md.
- Tests: `internal/logfwd` (conversion, configuration, shipping, retry, resume, refusal, injection and size bounds, with a fake journalctl and a recording sender), `cmd/osbc-logfwd` (the whole program against a local TLS collector, an untrusted certificate, exit codes), `internal/alarm` (SendLogs), `packaging/appliance/logfwd_test.go` (unit hardening, image lines, appliance check).

Security review findings applied: batches are bounded by the size of the encoded record (1 MiB), the fields journald sets itself (`_COMM`, `_EXE`, `_UID`, `_GID`) are shipped so forged entries can be told apart, only the system journal is read, the program refuses to run as root, and the unit got `ProtectProc`, `ProcSubset`, `PrivateIPC`, `RemoveIPC`, `KeyringMode`. Not applied: a `SystemCallFilter=~@privileged @resources` (not testable without an appliance), a lock file against a second instance, and an owner check of the configuration file (follow-ups).

Deviations from the first design: the files are in the product image (`packaging/sbc`, where every Go program and unit of the product is built, and which the appliance layer derives from) rather than the appliance Containerfile, which has no Go build stage; the configuration is in `/etc/osbc-logfwd/` instead of `/etc/osbc/` because `/etc/osbc` is closed to everyone but root and the group `kamailio` (a group the shipper must not have); a fixed user instead of `DynamicUser` so the token and key can be owned by it (mode 0600, the rule of the alarm channels); the start point of a first start is read once (`journalctl --lines=1`) and saved, so a restart cannot skip entries.

## Testing Needed

Done here: `go test -race` for `internal/logfwd`, `cmd/osbc-logfwd`, `internal/alarm`, `internal/hygiene`, `packaging/...`; `make lint` (0 issues).

Needs a running appliance and a collector (not done): build the image (`make appliance-image`) and run `sh packaging/appliance/check-appliance.sh`; on a booted appliance write the configuration, `osbc-logfwd check`, start the service and see the records in a real OpenTelemetry Collector and Elasticsearch/Loki (the collector example in MONITORING.md was not run); confirm `systemd-analyze security osbc-logfwd` and that the service reads the journal as `osbc-logfwd` once the other change makes the journal root-and-group only; stop the collector for several minutes and see the catch-up and no loss; check SELinux (enforcing) does not deny the service; the 45-minute `make integration` is the owner's.

Follow-up: show the shipper's state (`status.json`) in `GET /v1/status` like `audit_forward` (not done: no API change in this change); an alarm when the shipper has not delivered for a while.
