# Alarms

The management service keeps a **persistent alarm engine** (`internal/alarm`). An alarm is raised while a condition is true and cleared when it
is not; it is kept in `alarms.json` in the state directory (mode 0600, written atomically), so a restart does not make an alarm disappear. An
unknown or damaged file stops the service from starting instead of being ignored.

- **Catalogue.** A closed list of alarms (below). A source can raise only these, each with an optional *key* (the trunk for `trunk.tls`, the
  destination for `alarm.delivery.failing`) and a detail of at most 512 characters (control characters removed). Raising the same alarm
  again only shows it was seen again.
- **Severity.** critical, major, minor, warning, info.
- **Acknowledgement.** An operator or administrator (`alarms.ack`) says they have seen an active alarm (`alarm ack NUMBER`, `POST
  /v1/alarms/{seq}/ack`); it is audited, shows who and when, and the alarm stays active until its condition goes.
- **History.** The newest 500 cleared alarms are kept. At most 500 alarms can be active at once; another is refused with an error in the log.
- **Delivery.** Every raise, repeat, acknowledgement and clear is an event, queued in the state file until a channel has taken it (at most 1000;
  the oldest is dropped and counted when the queue is full). A **critical** alarm that is still active is delivered again every 24 hours.
  The channel today is **syslog over TLS** (RFC 5424 in RFC 5425 frames, application name `osbc-alarm`, facility local0, the severity of the
  alarm; `[osbc@32473 seq id key severity state detail]`) to the collector given by `osbc-api serve -syslog-addr` (the same one as the audit log,
  with the same certificate rules; there is no plaintext and no way to switch the certificate check off). Without a collector the events are
  dropped as they are made and the alarms are still kept and shown. A channel that cannot deliver raises `alarm.delivery.failing`.
- **Sources today.** The service decides the license, clock, time-source and audit alarms itself, every 30 s, from what its status shows. The
  alarms of the signalling service and the media relay come from `osbc-sigstatus` (a helper run every 30 s by `osbc-sigstatus.timer` as a user of its own in the group of the signalling service, not as root; it
  asks systemd and the signalling service's control socket (mode 0660) and publishes `/run/osbc-sigstatus/status.json`): the service down (`signalling.down`),
  three restarts in ten minutes (`signalling.restarting`), the media relay down when it runs on this host (`media.relay.down`), a TLS trunk
  with no address that showed a certificate naming it for a minute (`trunk.tls`, one per trunk), and an emergency call refused (`emergency.refused`,
  while an emergency refusal counter has risen in the last ten minutes). A control socket that gives no counters is `signalling.counters.unknown`. A status older than two minutes is `signalling.status.unknown` (the helper
  is itself watched), and the alarms of the signalling service stay as they were until a current status says otherwise.
  **Not built yet:** shared-memory and worker saturation, 503 to a trusted source, webhook, SNMP and OTLP channels, the dead-man heartbeat towards
  a collector, certificate expiry, disk and CDR alarms, HA alarms (see [ROADMAP.md](ROADMAP.md)).

## Catalogue

| Alarm | Severity | Meaning |
|---|---|---|
| `license.grace` | critical | The license has expired: the system is in its grace period and is not operating under a valid license |
| `license.expired` | critical | The license and its grace period have ended: 911 features and Enterprise capacity are off |
| `license.support_ended` | major | Updates are no longer covered by the license |
| `license.build_grace` | major | This build is not covered by the license and runs in its grace period |
| `license.build_not_covered` | critical | This build is not covered by the license |
| `license.clock` | critical | The system clock was found to have gone back, or the license clock guard is locked |
| `license.time_sources` | major | The host's time sources are not the ones a subscription license requires |
| `audit.forward.failing` | major | The audit log cannot be forwarded to the collector |
| `audit.rotation.failing` | major | The audit log cannot be rotated |
| `trunk.tls` | major | A TLS trunk has no address with a verified certificate that names it |
| `signalling.down` | critical | The signalling service is not running |
| `signalling.restarting` | critical | The signalling service keeps restarting |
| `media.relay.down` | critical | The media relay is not running |
| `signalling.counters.unknown` | major | The signalling service is running but its counters cannot be read, so refused emergency calls and TLS trunks are not watched |
| `signalling.status.unknown` | major | The state of the signalling service is not known: its status is missing or out of date |
| `emergency.refused` | critical | An emergency call was refused (capacity, source, or a TLS trunk without a verified certificate) |
| `alarm.delivery.failing` | major | Alarms cannot be delivered to a destination |
