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
- **Delivery.** Every raise, repeat, acknowledgement and clear is an event, numbered and kept in the state file until **every channel** has taken
  it (each channel has its own place in the queue, so a slow or broken destination does not hold up another; at most 1000 events are kept, the
  oldest is dropped and counted when the queue is full, and a channel that is set up later starts with the oldest event that is still kept).
  A **critical** alarm that is still active is delivered again every 24 hours. A channel that cannot deliver raises `alarm.delivery.failing`
  for its name. An event that a channel's server refuses **for good** (a webhook or InfluxDB answer of 400, 413 or 422: a point outside the retention
  of the bucket, a field of another type) is tried three times and then skipped, counted (`osbc_alarm_events_rejected_total`) and reported in the
  service's output, so that one event cannot hold up the later ones. Only one event is skipped at a time: when the next one is refused as well, the fault
  is the channel's (a schema or a signature the server does not accept), the queue is held and `alarm.delivery.failing` stays raised until the server takes
  an event; any other failure (the server down, a bad credential, 429, 5xx) is retried for ever. With no channel the events are dropped as they are made and the alarms are still kept and shown.
- **Channels.** Set in the channels file (`osbc-api serve -alarm-channels FILE`, default `/etc/osbc-api/alarms.json`; absent means none; a plain
  file that others cannot write, at most 16 channels, an unknown field is an error). It holds no secret: keys and tokens are other files, mode
  0600. Every channel has a `name` (lower case, unique), a `type` and an optional `min_severity` (`critical`, `major`, `minor`, `warning`,
  `info`; the default is `info`: all alarms). The audit collector given by `-syslog-addr` is also a channel, named `syslog`. There is no plaintext
  channel and no way to switch the certificate check off. Every file a channel reads (certificates, keys, secrets) must be a plain file, not a link, that group
  and others cannot write, and keys and secrets must not be readable by them either. **A channel with a `min_severity` is only exercised when an event
  at that level comes**: a broken endpoint is found when the first such alarm is delivered, unless the channel has a heartbeat (below). `dropped_events` counts the events the slowest channel lost, not events lost by all.

  **Heartbeat.** `"heartbeat_seconds": 300` at the top of the channels file (or in one channel, where `0` turns it off) sends every channel, **whatever its
  `min_severity`**, an event of the kind `heartbeat` (alarm id `heartbeat`, severity `info`, alarm number 0, the detail `every N seconds`) every N seconds
  (30 to 86400; absent or 0 is never; the first goes out five seconds after the service starts). It is not an alarm: it is not queued (one that waited
  out an outage and arrived late would say the SBC is alive when it was not), numbered, kept or repeated, and a restart loses none that matter. It does
  two things. A receiver that stops getting it for a few intervals knows the SBC, or the path to it, is down: an SBC that is silent cannot alarm about itself.
  And a channel that only critical alarms ever reach is found broken when its heartbeat fails, not when the first critical alarm needs it: after **two**
  heartbeats in a row that a channel does not take, the alarm `alarm.delivery.failing` is raised for `<channel>:heartbeat`, and it ends at the first one that is
  taken. In each channel's format: syslog `state="heartbeat"`, severity informational; webhook `"kind":"heartbeat"`; InfluxDB `kind=heartbeat`; OTLP `alarm.state`
  `heartbeat`; SNMPv3 the notification `<enterprise>.10.0.5` (`osbcAlarmHeartbeat`). Filter heartbeats out of your alarm views by the id `heartbeat`. The audit
  collector channel named `syslog` (`-syslog-addr`) has none. A channel that is down raises two alarms, `<channel>` (events wait for it) and `<channel>:heartbeat`; the
  alarm of a heartbeat that is no longer sent (the interval set to 0, the channel renamed) is ended at the next start.

  | `type` | Fields | What it does |
  |---|---|---|
  | `syslog` | `addr` (host:port), `server_name`, `ca_file`, `cert_file`, `key_file` | RFC 5424 in RFC 5425 frames over TLS 1.2 or later; application name `osbc-alarm`, facility local0, the severity of the alarm; `[osbc@68265 seq id key severity state detail]` (68265 is the enterprise number of TFTSR, see `snmpv3`) |
  | `webhook` | `url` (https), `server_name`, `ca_file`, `cert_file`, `key_file`, `secret_file`, `bearer_file` | one POST of JSON per event (`{"version":1,"host":..,"kind":..,"time":..,"alarm":{..}}`); `X-OSBC-Signature: sha256=<hex HMAC-SHA256 of the body>` when there is a secret, `Authorization: Bearer` when there is a token; any answer but 2xx is a failure and the event is tried again; redirects are not followed and no proxy is used |

  | `influxdb` | `url` (`https://host[:port]`), `org`, `bucket`, `token_file`, `server_name`, `ca_file`, `cert_file`, `key_file`, `metrics_every_seconds` | writes each event as a point of the measurement `osbc_alarm_event` (tags `host`, `id`, `kind`, `severity`; fields `seq`, `key`, `title`, `detail`, `acked_by`) to the write API of InfluxDB 2 (`Authorization: Token`, precision ns). With `metrics_every_seconds` (10 to 3600) it also writes the metrics of the SBC ([MONITORING.md](MONITORING.md)) every so often: one point per series, the metric's name as the measurement, its labels and `host` as tags, the number as the field `value`. A failed metrics write is reported once in the service's output when it starts and once when it ends; the alarm for a channel that cannot deliver is the events'. |

  | `otlp` | `url` (`https://collector:4318`, a path prefix is allowed), `bearer_file`, `server_name`, `ca_file`, `cert_file`, `key_file`, `metrics_every_seconds` | OTLP/HTTP in its JSON encoding to an OpenTelemetry collector: each event is one **log record** at `<url>/v1/logs` (resource `service.name=osbc`, `host.name`, `service.version`; severity FATAL for critical, ERROR major, WARN2 minor, WARN warning, INFO for info, cleared and acknowledged; body = title and detail; attributes `event.name`, `alarm.id`, `alarm.key`, `alarm.severity`, `alarm.state`, `alarm.seq`, `alarm.acked_by`). With `metrics_every_seconds` (10 to 3600) the metrics of the SBC ([MONITORING.md](MONITORING.md)) go to `<url>/v1/metrics`: gauges, and cumulative monotonic sums for the counters, the labels as attributes. A bearer token comes from a file only its owner can read. |

  | `snmpv3` | `addr` (host:port, UDP), `user`, `auth` (`sha1`, `sha224`, `sha256`, `sha384`, `sha512`), `auth_password_file`, `priv` (`aes128`, the default, or `none`), `priv_password_file`, `notify` (`trap`, the default, or `inform`), `engine_id` (hex, traps only), `enterprise`, `context_name` | SNMPv3 **traps** or **informs** (SNMPv2-Trap PDUs in SNMPv3 messages, User-based Security Model): always authenticated (HMAC-SHA, RFC 3414; HMAC-SHA-2, RFC 7860), encrypted with AES-128 (RFC 3826) unless `priv` is `none`; there is no MD5, no DES and no message without authentication. Passwords (at least 8 characters) are read from files only their owner can read. Each event is one trap, `<enterprise>.10.0.1` raised, `.2` cleared, `.3` acknowledged, `.4` repeated, with the objects of [OSBC-ALARM-MIB.txt](OSBC-ALARM-MIB.txt) (`enterprise` is `1.3.6.1.4.1.68265` unless you set your own; 68265 is the number IANA gave TFTSR). **The MIB comes from the SBC**, with the number this SBC sends under: the button "Download the MIB" at the channel on the page Alerts and metrics, `osbc-cli show mib OSBC-ALARM-MIB`, `GET /v1/mibs/OSBC-ALARM-MIB`, or the folder `mibs` of the installer medium. **A trap is not acknowledged**: the SBC cannot tell whether it arrived, so for an alarm that must not be missed use `"notify": "inform"` (below) or also send it to a channel with an acknowledgement. **Informs** (`"notify": "inform"`) are the same notifications, confirmed: the receiver answers each with a Response and the SBC sends it again (up to three tries, five seconds apart, the same message each time) until it does; a notification the receiver does not confirm is an undelivered event, so it is retried, held and raised as a delivery alarm like a webhook's, and one the receiver answers with an error status is skipped after three tries like a webhook's 422. With informs **the receiver is the authoritative engine** (RFC 3411): the SBC asks the receiver for its engine ID, boots and time before the first INFORM (RFC 3414 discovery) and again whenever the receiver says its clock or engine changed (it restarted); no engine ID is kept or configured on the SBC (`engine_id` is refused), and the receiver's user is made **without** an engine ID (net-snmp: `createUser osbc SHA-256 <auth password> AES <priv password>` and `authUser log osbc`). Needs the receiver to answer on the address the SBC sends to (the reply returns to the SBC's own port; a firewall that lets the trap through but not the answer shows as an undelivered event). For traps the SBC is the authoritative engine: its engine ID (made at the first start and kept in `snmpv3-<name>.json` in the state directory, or the one you give) and its count of boots (one more at every start) are in every message, and **the receiver must be set up with this engine ID and the user's passwords** (net-snmp: `createUser -e 0x<engine id> osbc SHA-256 <auth password> AES <priv password>` and `authUser log osbc` in `snmptrapd.conf`). Set `engine_id` yourself to know it in advance. Texts are cut to 255 octets. With `priv: none` the alarm texts travel in the clear (signed, not hidden). The engine ID must be unique to each SBC (two SBCs with one ID and one key have separate boot counters, and the receiver drops the one with fewer), and after a restore of the state directory from a backup the count of boots may be lower than the receiver last saw: it drops traps until the count passes it or you remove the user's engine from the receiver. The authentication and privacy passwords must differ; a trailing space or control character in a password file is part of the password (trailing line endings are removed). |

  ```json
  {"channels": [
    {"name": "ops", "type": "webhook", "url": "https://hooks.example.com/osbc", "ca_file": "/etc/osbc-api/hooks-ca.pem",
     "secret_file": "/etc/osbc-api/hooks.secret", "min_severity": "major"},
    {"name": "siem", "type": "syslog", "addr": "siem.example.com:6514", "ca_file": "/etc/osbc-api/siem-ca.pem"},
    {"name": "tsdb", "type": "influxdb", "url": "https://influx.example.com:8086", "org": "ops", "bucket": "osbc",
     "token_file": "/etc/osbc-api/influx.token", "ca_file": "/etc/osbc-api/influx-ca.pem", "metrics_every_seconds": 30},
    {"name": "otel", "type": "otlp", "url": "https://otel.example.com:4318", "ca_file": "/etc/osbc-api/otel-ca.pem",
     "bearer_file": "/etc/osbc-api/otel.token", "metrics_every_seconds": 60},
    {"name": "nms", "type": "snmpv3", "addr": "nms.example.com:162", "user": "osbc", "auth": "sha256", "auth_password_file": "/etc/osbc-api/snmp-auth.pw",
     "priv_password_file": "/etc/osbc-api/snmp-priv.pw"}
  ]}
  ```
- **Sources today.** The service decides the license, clock, time-source and audit alarms itself, every 30 s, from what its status shows. The
  alarms of the signalling service and the media relay come from `osbc-sigstatus` (a helper run every 30 s by `osbc-sigstatus.timer` as a user of its own in the group of the signalling service, not as root; it
  asks systemd and the signalling service's control socket (mode 0660) and publishes `/run/osbc-sigstatus/status.json`): the service down (`signalling.down`; also when it has been stopping or finishing its start for 3 minutes: a planned stop waits for calls and is no fault, [KEEP-CALLS.md](KEEP-CALLS.md)),
  three restarts in ten minutes (`signalling.restarting`), the media relay down when it runs on this host (`media.relay.down`), a media relay that ended by itself, though systemd had it running again within seconds
  (`media.relay.crashed`, from the first restart that systemd made, for an hour after the last; save the journal of `rtpengine` for support), a TLS trunk
  with no address that showed a certificate naming it for a minute (`trunk.tls`, one per trunk), a trunk whose host name does not resolve (`trunk.dns`, one per trunk: after a minute when no address is known, after five when its last known address is in use), an allowed source by name that does not resolve (`source.dns`, one per name, after five minutes), calls from such a trunk or source that will be refused within six hours or are refused (`dns.trust_ending`, `dns.trust_ended`: the text says since or from when and what to enter), a resolver that has not finished a run for five minutes (`dns.stalled`), and an emergency call refused (`emergency.refused`,
  while an emergency refusal counter has risen in the last ten minutes). A control socket that gives no counters is `signalling.counters.unknown`. A status older than two minutes is `signalling.status.unknown` (the helper
  is itself watched), and the alarms of the signalling service stay as they were until a current status says otherwise.
  The LoST sidecar (see [LoST routing](#lost-routing)) is read the same way. **Not built yet:** worker saturation (Kamailio keeps no count of busy workers) (the call detail record alarms are [below](#call-detail-records)).

## Catalogue

| Alarm | Severity | Meaning |
|---|---|---|
| `license.calls.full` | critical | A hard limit of calls is reached (free tier, trial or lab license): the next call is refused, a 911 call included |
| `license.grace` | critical | The license has expired: the system is in its grace period and is not operating under a valid license |
| `license.expired` | critical | The license and its grace period have ended: 911 features and Enterprise capacity are off |
| `license.support_ended` | major | Updates are no longer covered by the license |
| `license.build_grace` | major | This build is not covered by the license and runs in its grace period |
| `license.build_not_covered` | critical | This build is not covered by the license |
| `license.clock` | critical | The system clock was found to have gone back, or the license clock guard is locked |
| `license.time_sources` | major | The host's time sources are not the ones a subscription license requires |
| `auth.locked` | minor | Logins were refused because too many had failed (a guess at a password, or a user locked out by someone else): the audit log has the source |
| `auth.users.changed` | major | A user was made, deleted or given another role (the alarm says who did it and to whom) |
| `alarm.state.unsaved` | major | The alarm state cannot be written to disk (a full disk?): alarms are held in memory and delivered, and are lost if the service restarts before it can be written |
| `auth.users.unchecked` | major | Changes of users made on the host could not be checked because the audit log does not verify |
| `disk.high` | major | A filesystem the SBC writes to is 85% full or more (its name is the key): the audit log, the alarms and the configuration need room |
| `disk.critical` | critical | A filesystem the SBC writes to is 95% full or more: the audit log can no longer be written when it is full |
| `audit.forward.failing` | major | The audit log cannot be forwarded to the collector |
| `audit.console.records` | major | Records of what was done on the console did not reach the audit log: they were refused, or cannot be taken |
| `audit.rotation.failing` | major | The audit log cannot be rotated |
| `trunk.tls` | major | A TLS trunk has no address with a verified certificate that names it |
| `trunk.dns` | major | The host name of a trunk does not resolve: calls go to its last known address, or are not sent to it when none is known |
| `source.dns` | major | The host name of an allowed source does not resolve: calls from it are taken from its last known addresses, for a day at most |
| `dns.trust_ending` | critical | Within 6 hours calls from a trunk or an allowed source, 911 included, will be refused: its host name does not resolve, and the last known addresses are not trusted for longer |
| `dns.trust_ended` | critical | Calls from a trunk or an allowed source, 911 included, are refused: its host name has not resolved for too long |
| `dns.not_kept` | major | The last known addresses of the host names cannot be written to the disk: after a restart of the host in an outage of DNS there are none, or old ones |
| `dns.stalled` | critical | The resolver of the host names has not finished a run for more than 5 minutes: calls from their addresses are refused an hour after its last one |
| `signalling.down` | critical | The signalling service is not running |
| `maintenance.quiesced` | critical | The SBC is quiesced and refuses new calls |
| `signalling.restarting` | critical | The signalling service keeps restarting |
| `media.relay.down` | critical | The media relay is not running |
| `media.relay.crashed` | critical | The media relay ended unexpectedly and was started again: every call that was up at that moment lost its audio |
| `tls.cert.expiring` | major | A TLS certificate or CA file ends within 30 days |
| `tls.cert.expired` | critical | A TLS certificate or CA file has ended |
| `tls.cert.notyet` | major | A TLS certificate of the SBC (or every certificate of a CA file) is not valid yet by this host's clock: peers refuse it, or this host refuses theirs |
| `tls.cert.unreadable` | major | A TLS certificate or CA file cannot be read, or holds no certificate |
| `tls.cert.pair` | critical | A TLS certificate the signalling service uses and its private key do not match, or one of the files is missing or empty: the service runs on the pair it has loaded and will not start again |
| `system.boot.open` | major | The boot menu of the SBC can be edited: whoever sits at the machine, or at its console in the hypervisor, can become root |
| `system.close.unchecked` | major | The SBC is closed, but not all of it could be checked or closed again: show status in the console says what |
| `config.revert.waits` | major | A commit that was not confirmed has not gone back yet, because a 911 call is ringing and the restart would cut it: it goes back when the call is answered or ends. Confirm the commit to keep it. For a change that did not come to its end (nothing to confirm), network revert anyway in the console of the SBC ends the wait |
| `config.services.stale` | major | The signalling service (or the media relay) may not run the installed configuration: a restart failed, the files were put back, and it was not restarted on them, because a 911 call was ringing or that restart failed too. Nothing restarts it by itself. A commit or a rollback by a person does: roll back to the running version (config rollback VERSION in the console of the SBC). Where that restarts the media relay while calls are up, their audio is cut, and the phrase for that is asked (in the console: config rollback VERSION anyway). A start of the machine clears it |
| `config.takeback.failed` | major | A change made in the console could not be taken back as a whole: the detail says what is as before, what is not, and what to do |
| `tls.cert.name` | minor | The certificate of the web interface and the API on this node does not name the management address of the pair: clients that verify it refuse the connection there |
| `tls.cert.web.expiring` | major | The certificate the web interface and the API serve ends within 30 days, or another one they send with it does or has ended |
| `tls.cert.web.expired` | critical | The certificate the web interface and the API serve has ended: clients that verify it refuse the connection |
| `tls.crl.missing` | major | A TLS context has addresses for revocation lists and no list is kept for it: its peers' certificates are not checked for revocation |
| `tls.crl.stale` | major | The revocation list of a TLS context is running out (a quarter of its life is left) and the refresh has not brought a new one |
| `tls.crl.expired` | critical | The revocation list of a TLS context has ended: while the profile still names it its peers are refused, and once it is dropped they are not checked for revocation |
| `tls.crl.fetch.failing` | major | The revocation lists of a TLS context cannot be fetched (12 hours with no list, or no first list in an hour), or the fetcher does not report |
| `tls.crl.apply.failing` | major | The TLS profile was loaded again several times for the revocation lists and still does not name the lists it should: no more attempts are made until the lists change |
| `tls.crl.status.unknown` | major | The installer of the revocation lists does not report: a list that has ended would not be noticed |
| `tls.ocsp.revoked` | critical | A pinned peer certificate is revoked according to the OCSP responder: the peer is refused |
| `tls.ocsp.expired` | critical | The OCSP answer for a pinned peer certificate has ended and none has come since: the peer is refused |
| `tls.ocsp.stale` | major | The OCSP answer for a pinned peer certificate is running out (a quarter of its life is left) and the refresh has not brought a new one |
| `tls.ocsp.missing` | major | No OCSP answer is kept for a pinned peer certificate: the peer is not checked for revocation |
| `tls.ocsp.fetch.failing` | major | The OCSP responder of a TLS context has not answered for 12 hours |
| `tls.ocsp.status.unknown` | major | The installer of the OCSP answers does not report: a revoked certificate would not be noticed |
| `signalling.memory.high` | major | 80% or more of the signalling service's shared memory is in use: dialogs, transactions and tables live there, and at 100% calls fail |
| `signalling.memory.critical` | critical | 90% or more of the signalling service's shared memory is in use: new calls are about to fail |
| `signalling.calls.lost` | major | Calls that were up when the signalling service was restarted could not be kept: their audio goes on, but nothing ends them and they have no record |
| `signalling.calls.silent` | major | Calls that were up when the signalling service was restarted go on without audio: the media relay does not hold their sessions. Nothing ends them; the parties hang up, or a person ends them |
| `signalling.calls.uncopied` | minor | The copy of the calls that are up is not made: if the signalling service is killed now, the calls are lost (a restart keeps them) |
| `media.dropped` | major | Many media packets are refused: audio comes from addresses that no trunk lists (media_networks or proxy sets), and the calls that send it are silent in that direction |
| `media.filter` | major | The media filter cannot keep the addresses of its host names current or does not report: audio from a name whose address it does not have is refused |
| `media.ports.high` | major | 70% or more of the media relay's ports are in use: a session that nothing released keeps its ports until the reaper or a person releases it, and at 100% every new call is refused. Sessions without a call: media sessions lists them, media release releases one |
| `media.ports.critical` | critical | 90% or more of the media relay's ports are in use: new calls, emergency calls too, are about to be refused. Sessions without a call: media sessions lists them, media release releases one |
| `media.reaper.stalled` | major | The dialogs of the signalling service have not been listed for some minutes, so no media relay session without a dialog is released |
| `media.sessions.stuck` | major | Sessions of ended calls are still in the media relay after their release, with their ports: the relay says that it released them and has not. Take a support bundle and call support; a restart of the relay frees them and ends the audio of every call |
| `media.sessions.unproven` | minor | Sessions of the media relay have no dialog and have been quiet for long, and nothing proves that their calls have ended: the signalling service was restarted, or the node took the calls over, after they began. They stay, with their ports: the relay releases no session by time. An administrator can list them (media sessions) and release one (media release), which cuts its audio if it is in use; a restart of the relay frees them all and ends the audio of every call |
| `media.source.unexpected` | major | Audio of a call comes from an address the side is not allowed to send from (media_source learned or signalled), or, with a relay that lists RTP sources, from more than one source at once: a stranger may be sending into the call, or a party sends in a way its media_source does not fit |
| `media.source.changed` | warning | The far media address of a call changed and nothing was signalled: a party that roams or a carrier that moved its media, or somebody who took over the audio |
| `media.source.changed.emergency` | major | The far media address of an emergency call changed and nothing was signalled: somebody may have taken over the audio, and the caller may no longer hear the other side |
| `signalling.counters.unknown` | major | The signalling service is running but its counters cannot be read, so refused calls and TLS trunks are not watched |
| `signalling.status.unknown` | major | The state of the signalling service is not known: its status is missing or out of date |
| `invite.refused` | major | Calls were refused with a 503 over a trunk's call limit or rate of calls |
| `invite.ratelimited` | minor | INVITEs were refused with a 503 over a source's rate or the global rate: a flood (a spoofed source can cause it), or a peer sending more than its limit |
| `i3log.status.unknown` | major | The status of the i3 logging service is missing or not current: it may not be running, and events of emergency calls may not be recorded or delivered |
| `i3log.server_unreachable` | major | A Logging Service cannot be reached: the events of calls wait in the spool, which has a limit of size and age |
| `i3log.events_lost` | critical | Events of emergency calls were lost: the record at the Logging Service is incomplete |
| `i3log.events_refused` | major | A Logging Service refused events (they are kept in the spool's quarantine for the operator) |
| `msrp.status.unknown` | major | The status of the MSRP relay is missing or not current: it may not be running, and emergency text may not be carried |
| `msrp.sessions.refused` | critical | A text session was refused because the MSRP relay holds as many as it may |
| `msrp.sessions.high` | major | 90% or more of the MSRP relay's sessions are in use: at the limit new text sessions are refused |
| `msrp.connect.failed` | major | The MSRP relay could not connect to a peer that waits for it: that session carries no text |
| `msrp.tls.refused` | minor | The MSRP relay refused a secure connection whose certificate did not verify |
| `msrp.revocation.unchecked` | major | The MSRP relay cannot read the revocation list of a TLS context: it keeps the one it read before until that ends, or checks nothing |
| `msrp.text.declined` | major | A call that offered audio and text was carried without the text: the text could not be set up, or ended while the call went on |
| `siprec.status.unknown` | major | The status of the recording client is missing or not current: it may not be running, and calls may not be recorded |
| `siprec.unrecorded` | critical | An emergency call went on with no recording because no recording server answered, the media relay gave no copy, there were no media ports for one, or its recording lost its audio (fail open) |
| `siprec.no_server` | major | A recording was asked for and no recording server answered, the media relay gave no copy, the limit of recordings was reached, or a recording lost its audio: the call is not recorded |
| `siprec.calls.not_recorded` | major | Calls that are to be recorded are up and are not recorded: every try failed, a recording lost its audio, the call could not be found as it is listed, or recording may take no more media ports; or the recording server did not take the codec a call uses |
| `siprec.ports.unknown` | minor | The recording client cannot count the media ports in use: it does not see when few are left for calls (it still takes at most half of them) |
| `snmp.status.unknown` | minor | The status of the SNMPv3 agent is missing or not current: it may not be running, and a monitoring system gets no answer |
| `snmp.address.unavailable` | minor | The SNMPv3 agent cannot listen on a management address of this node |
| `snmp.users.missing` | minor | A user of the SNMPv3 agent has no usable password files on this node, and cannot ask it |
| `snmp.setup.failed` | minor | The SNMPv3 agent could not be set up with the configuration and the passwords of this SBC: a change is not in effect for it |
| `snmp.auth.failed` | warning | The SNMPv3 agent refused messages of an allowed source: a user or a password that it does not know, or no encryption |
| `cdr.write.failing` | major | The call detail record store cannot be written, or its queue cannot be read: finished calls are lost after two minutes (one with less than 128 MB of shared memory) |
| `cdr.records.lost` | major | Call detail records were lost (calls that ended with no data of the call on this node after a takeover, a flood over the limit, records that waited too long in the queue, or queue entries that were not records): some calls have no record |
| `cdr.status.unknown` | major | The status of the call detail record service is missing or not current: it may not be running, and finished calls may not be recorded |
| `lost.unreachable` | major | The LoST sidecar does not answer, or every LoST server is unavailable: calls that need a mapping go to the default trunk |
| `lost.default_routing` | major | Calls went to the default trunk because LoST could not answer (a timeout, an unreachable or failing server, a refusal, an overload, or no answer from the sidecar) |
| `lost.unmapped_uri` | major | LoST answered with a mapping none of whose URIs is a configured trunk: calls went to the default trunk |
| `capture.feed_unreachable` | major | A capture feed over tcp or tls cannot be reached or is too slow, or its password file is missing on this host, so its copy is dropped; calls are not affected |
| `capture.feed_dropping` | minor | A capture feed drops copies because its queue is full, it is over its rate cap, a message is too large, or sends fail; calls are not affected |
| `calls.emergency.overlimit` | major | An emergency call was let in over a trunk's limit of calls or the licensed number of calls |
| `calls.ringing.long` | minor | Calls have rung for more than 10 minutes without an answer: they go on; if they are not real calls, end them by their source (calls end) |
| `calls.long` | minor | A call has been up longer than max_call_seconds: it goes on; end it by its Call-ID (calls end) if it is dead |
| `emergency.refused` | critical | An emergency call was refused (capacity, source, or a TLS trunk without a verified certificate) |
| `ha.peer.lost` | major | The peer node cannot be heard on either heartbeat path: an active node is running with no standby; a standby will fence the peer or take over, or wait, as the site chose (see ha.fence.hold and ha.pair.unformed); after a start node 2 first leaves node 1 the time of a whole fence, counted while the gateway answers (the alarm then says how long) |
| `ha.path.lost` | minor | One of the two heartbeat paths to the peer is lost (the other still works): a second fault would be taken for the loss of the peer |
| `ha.gateway.lost` | major | This node cannot reach the upstream gateway: it never takes over while this lasts, and an active node hands over when its standby says, on both paths, that it reaches the gateway and can take over |
| `ha.failover` | major | The active role changed from one node to the other: the node that took over and the reason are in the alarm text, with the result of the fence when there was one |
| `ha.split.brain` | critical | Both nodes say they are active: the node with the higher term (then the lower node id) stays active and the other steps down, but calls and registrations may have been split in the meantime |
| `ha.replica.refused` | major | The standby refused the configuration the active node pushed (the reason is in the alarm): the standby does not hold what the active node runs, and a failover now would run an older configuration |
| `ha.replica.behind` | major | The standby has not taken the running configuration of the active node for a minute or more (it cannot be reached, or does not answer): a failover now would run an older configuration |
| `ha.replica.off` | major | This node is in a pair but does not replicate (no service user for the HA service is set, or it is not one that can be trusted): it neither pushes its configuration and alarm state nor takes the other node's, so a failover would run what this node holds |
| `ha.calls.behind` | major | The standby holds clearly fewer calls than the active node said it holds, for a minute or more: the copy of the dialogs and call slots is not keeping up, and a failover now would lose the calls it lacks |
| `ha.calls.lost` | major | This node took over from the old active node and holds clearly fewer calls than the old active node had said it held (the detail says how many): those calls are gone. The alarm stays for 15 minutes |
| `ha.fence.hold` | major | The standby has found the active node silent and is not taking over by itself: there is no fence, or the fence failed, and the site chose to hold. A fence that failed is tried again about every 30 seconds while the peer is silent. Otherwise a person decides: power the other node off, then take over by hand on this node (Maintenance, Take over by hand, or ha takeover in its console) |
| `ha.pair.unformed` | major | This node does not power its silent peer off and does not take over by itself, because it is not known that the two nodes of this pair have heard each other on both heartbeat paths, with the addresses these have now (the other node is not installed yet, an address of ha.link or ha.second was changed on one node only or is wrong, a new key, another machine behind the fence, or a lost record; the reason is in the alarm). It is raised while the other node is heard on one path only, too: if that one goes silent then, this node waits. It is also raised, on the active node too, when that cannot be written to the disk; the alarm then says whether osbc-ha must not be restarted. That holds with either value of on_fence_failure, and with no fence too: two nodes that do not hear each other could both be active. It ends when they hear each other on both paths; if the other node is dead or not there yet and calls must run, power it off and take over by hand (Maintenance, Take over by hand, or ha takeover in its console) |
| `ha.fence.failed` | major | The attempt to power off the peer through its BMC failed: the standby has not taken over (or has, if the site chose to promote on a failed fence, also when the BMC says that the peer is still on, with the risk of two active nodes) |
| `ha.send.failing` | major | Heartbeats cannot be sent on a path to the peer: the route is gone or a firewall refuses them, and the peer sees this node as lost on it |
| `ha.heartbeat.refused` | minor | The heartbeats that come from the address of the peer have been refused for half a minute or more, and none was authentic: the two nodes have different keys, or the same node id (the alarm says which), so they do not hear each other |
| `ha.service.crashed` | major | The HA service of this node ended without being stopped and was started again (the alarm says how often in the last ten minutes, and stays for ten minutes after the last time). If this node was the active one, the other node takes the role when it runs, and calls that were being set up may have failed. A node that runs alone takes the role again itself after some seconds when the other one was confirmed powered off before the crash (by its controller, or by a person who took over by hand) or its controller confirms it now. Otherwise, with on_fence_failure: hold, nobody is active and a person has to take over by hand (ha.fence.hold). Once may be chance; when it happens again, take a support bundle and call support, and keep the other node active |
| `ha.sessions.unwritable` | major | This node cannot write to the session database of its peer (the peer's address on the HA link does not answer, refuses the password, or refuses the write): the media sessions of calls made from now on do not reach the peer, so a failover would lose their media; the reason is in the alarm |
| `ha.media.owner` | major | The media relay of this node does not follow the role of the node (the reason is in the alarm). On the active node the sessions of calls that were taken over keep their ports after the call, their recordings can go silent, and the next failover can lose them |
| `ha.sessions.missing.emergency` | critical | Calls that are up, an emergency call among them (or it is not known that there is none), are not in the media relay of the standby and would have no audio after a takeover (the alarm says how many). The standby loads them again by itself every few seconds; when the alarm stays for a minute, do not switch over before the calls have ended, take a support bundle and call support |
| `ha.sessions.missing` | major | Calls that are up are not in the media relay of the standby and would have no audio after a takeover (the alarm says how many). The standby loads them again by itself every few seconds; when the alarm stays for a minute, do not switch over before the calls have ended, take a support bundle and call support |
| `ha.sessions.unproven` | minor | Sessions that the active node's media relay does not have stay on the standby, because nothing proves that their calls have ended (a signalling service of one of the nodes was restarted after they began, or does not list its calls). They hold ports there: the relay releases no session by time, and a release by hand (media release) is made on the active node only |
| `ha.settings.pending` | major | A node of a pair still runs on the HA settings of before the last change: the active node takes new ones only after the standby holds the configuration and can take the role |
| `ha.active.quiesced` | critical | The active node of a pair is quiesced and refuses new calls, 911 included: resume it, or switch over to the standby |
| `ha.standby.quiesced` | critical | The standby of a pair is quiesced: it does not take over, so the pair has no failover until an operator resumes it |
| `ha.release.failed` | major | A node could not remove the virtual addresses (as a standby, or to hand over to its peer): both nodes may answer for them until it succeeds; it keeps trying |
| `ha.status.unknown` | major | The state of the HA service is unknown: its status file is old, missing or not right, so the service is not running or cannot publish; the pair may have no failover |
| `ha.key.invalid` | critical | The shared key of the pair is missing, unreadable or unsafe: this node cannot authenticate its peer, it will not take over, and the peer sees it as lost |
| `alarm.delivery.failing` | major | Alarms cannot be delivered to a destination |

## TLS certificates

`osbc-sigstatus` (in the group of the signalling service, so it can read `/etc/osbc/tls`) reads the end dates of the certificate and CA files the generated `tls.cfg` names and publishes them with the status; the management service,
which cannot read that directory, raises `tls.cert.expiring` (30 days or less before the end, major), `tls.cert.expired` (critical) and `tls.cert.unreadable` (a named file cannot be read or holds no certificate, major).
The SBC's own certificate and its chain are one alarm for each certificate; a CA file is **one alarm for the file, and only when nothing in it is valid for more than 30 days** (a bundle a carrier supplies may hold expired
roots that the operator cannot renew). The alarm key is a hash of the file (and of the certificate), the file name and the end date are in the detail. They end when the file is renewed, or when TLS is removed.

What the helper does: opens only files of the certificate directory, never follows a symbolic link, reads only a regular file of at most 1 MiB (a FIFO is refused, not waited for), publishes only what the certificate blocks say (a private
key in the same file is skipped), reads at most 64 certificates (the SBC's own files first; the rest is an `unreadable` alarm "too many certificates"), and publishes errors as fixed words (`missing`, `permission denied`,
`not a regular file`, `too large`, `no certificate`, `malformed certificate`), since the status is readable by every local user. A `tls.cfg` the helper cannot read clears nothing.

`tls.cert.pair` (critical) says that a certificate that `tls.cfg` names and its private key do not match, that the key is missing, or that one of the files is empty or cut so that no certificate or key begins in it. The helper compares them; nothing of the key is published. The service still runs on the pair it loaded when it
started, and would not start again: put the right files in place before a restart. It ends when the pair matches. Otherwise a pair is said not to match only when both files were read and differ: a file that the helper may not or cannot read, or a key of a kind it does not know, is not judged and raises nothing here.

`tls.cert.notyet` is raised for a certificate of the SBC's own (or of its chain: an intermediate that starts later is the one named) whose start date is more than two minutes ahead by this host's clock (a renewal installed early; the
expiry alarm of the certificate it replaces ends when the new file is read, so the renewal would look done), and for a CA file in which no certificate is valid yet. A CA file is judged by the roots that are valid now: a root that
starts later does not make up for one that ends first (the bundle is `tls.cert.expiring` until the new root starts). A date that ended before it began is `tls.cert.expired`, and an entry without a fingerprint or end date, or
with an error, is `tls.cert.unreadable` whatever its start. The clock is this host's: with a clock that is behind, peers accept what the alarm calls early; with one that is ahead the alarm says nothing (see `license.clock` and
`license.time_sources`). A certificate valid for less than 30 days goes from `notyet` to `expiring` when it starts. A status from an older helper has no start date, so nothing is said of it. **Not done:** revocation (CRL and OCSP) of the peers' certificates. A step of the clock raises or ends the alarms with it.

`system.boot.open` is raised when an installation or an upgrade found a boot menu that is not the one of the SBC, and left it as it is ([CONSOLE.md](CONSOLE.md)): `show status` says the same. It ends with the next
installation or upgrade that finds the menu it knows; a system whose menu was changed by hand is installed again from the ISO, and its backup restored.

`audit.console.records` is one alarm, whatever the number of records. The detail has how many files among the records of the console were refused since the management service started, and when the last one was; or, when records have waited for ten minutes, why.
A refused file is removed. It leaves a line with its name and the reason in the journal of the management service (at most ten lines at a time), and the audit log has the record `audit.console.refused` with the number. The console never writes
such a file: find out who did, or call support. Each command is in the journal of the console too (`show logs console`). The alarm ends when the records are taken again, and 24 hours after the last refused file. `service restart api` ends it earlier, because the count starts again; the records in the audit log stay.

`system.close.unchecked` is raised on an SBC that was closed before, when an upgrade (or its way back) could not check or close a part of the system again: an EFI partition that does not open, a setting of the SSH service in another file, an
account that cannot be read. The upgrade goes on, because the node would otherwise be left on neither release, and what was closed stays closed. It is raised too on a machine that was started by the BIOS and whose start file for UEFI could not be
closed: keep such a machine on the BIOS. The detail has the reasons, and `show status` has them as `NOT CHECKED`. The system is checked again at each start and at each upgrade while the alarm is up, and the alarm ends when nothing is found; a failure of that check stops no start. A cause that stays is a system to install again from the ISO.

`config.takeback.failed` is raised when a change that was made in the console (a backup, a configuration, a certificate, a change of the network) has to go back, because nobody confirmed it or because it was cut off, and five tries did not do it.
The detail says whether its files are the earlier ones again, and whether its configuration is still in force. The certificates of the signalling service stay with the configuration: when that does not go back, they do not either, and calls go on. `show status` has the same as `NOT TAKEN BACK`. Use `network revert` in the console, which tries again at once and says why when it does not succeed. Another configuration
(`config import`, `config rollback` to another version, or a commit in the web interface) ends it too, with the certificates of the change; a `backup restore` has to wait until then. The console tries again each hour; each try stops the web interface for a moment. Until the end most other changes are refused in the console, and no file is uploaded; [CONSOLE.md](CONSOLE.md#a-change-that-cannot-lock-you-out) has the list of what works, among it a backup, the reset of a password and an upgrade. The alarm ends when the change is taken back, or when somebody commits another configuration.
While a repair over SSH waits for `config confirm`, the alarm is down; when that repair is taken back, it is raised again. The alarm is raised at once, with another text, when the record of a change (its journal) is damaged: nobody knows then how far the change came, nothing is touched, and `network revert` is the way out. When that does not succeed, an upgrade is possible: at once when no configuration waits and none is unfinished, else in the console half an hour after the alarm.

`tls.cert.name` is about another certificate: the one of the web interface and the API (`-cert` of `osbc-api`). It is raised within half a minute while the running configuration has `ha.management_vip` and the certificate
**in use** on this node does not have that address as an IP address in its subject alternative names. Both nodes of a pair raise it, each for its own certificate: the standby too, since it answers on the address after a failover.
It ends when the service has started with a certificate that names the address ([OPERATIONS.md](OPERATIONS.md#the-certificate-of-the-web-interface-and-the-api)), or when the configuration has no such address any more. Clients that
use a DNS name for the management address and verify that name are not affected, but the alarm stays: put the address in the certificate too.

`tls.cert.web.expiring` (30 days or less before the end, major) and `tls.cert.web.expired` (critical) are about the end of that same certificate, on every node, in a pair or not. They follow the certificate **the running
service serves**, not the file: after the file is replaced the alarm stays until `osbc-api` is restarted, because until then clients still get the old one. An intermediate that the service sends and that ends,
or has ended, is `tls.cert.web.expiring` at most, because clients that know another way to an authority they trust still connect; a root in the file is not looked at. There is one alarm, about
the one that ends first, and its name and date are in the text. They have names of their own because `tls.cert.expiring` and `tls.cert.expired` follow the status of the signalling service.

## Revocation lists

A TLS context with `crl_urls` has its lists fetched every 6 hours by `osbc-crl` (see [CONFIG.md](CONFIG.md)). The management service reads what the fetcher and the installer
publish (`/run/osbc-crl/fetch.json` and `/run/osbc-crl-installed/status.json`, each older than 3 hours or 30 minutes taken as not reporting) for the contexts of the running
configuration, and raises, with the context as the key:

- `tls.crl.missing`: no list is kept (or the kept file is damaged). A new context whose first list has not had its hour is waited for; a context that had its list (the profile names it, or the file is damaged) or whose fetch failed is said at once. The owner's rule is to fail open then, so the peers are accepted unchecked: this is the alarm that says so.
- `tls.crl.fetch.failing`: no first list in an hour, or the refresh has failed for 12 hours since the last list that came, or the fetcher does not report. The text is what the fetcher says, if it is short plain words, and "the fetch failed" otherwise (the fetcher is not trusted with the text of an alarm).
- `tls.crl.stale`: a quarter of the list's life is left and no new one has come.
- `tls.crl.expired` (critical): a list has ended. The text says whether the profile still names it (the peers are refused until the profile is applied again) or no longer does (the peers are not checked for revocation).
- `tls.crl.status.unknown`: the installer has not reported for 5 minutes beyond the 30 that its state is believed (no key). The alarms about the contexts stay as they were while it is not reporting, since what the installer last said is not known to be over.
- `tls.crl.apply.failing`: see below.

### OCSP answers

A TLS context with `ocsp_url` and `ocsp_cert_files` has each pinned peer certificate checked by the responder it names (`osbc-crl` does it, as the same two programs: the fetcher asks, the installer checks the answers again with no network and loads the signalling service's table of refused certificates). The key of an alarm is `<context>/<file name>`.

- `tls.ocsp.revoked` (critical): the responder says the certificate is revoked; the peer is refused at once, in the certificate gate of its trunk.
- `tls.ocsp.expired` (critical): the last answer has ended and no new one came. The owner's rule is to fail closed while an answer is kept, so the peer is refused until a new answer arrives.
- `tls.ocsp.missing`: no answer has ever been kept (or the first fetch failed). The owner's rule is to fail open then: the peer is accepted unchecked, and this alarm says so. A new certificate whose first fetch has not failed is waited for an hour.
- `tls.ocsp.stale`: a quarter of the answer's life is left and the refresh has not brought a new one.
- `tls.ocsp.fetch.failing`: the responder has not given an answer for 12 hours. The text is what the fetcher says if it is short plain words.
- `tls.ocsp.status.unknown`: the installer has not reported for 5 minutes beyond the 30 its state is believed; the alarms about the certificates stay as they were meanwhile.

**The signalling service loads its TLS profile again** (no new version; the audit log records `config.reapply`, or `config.reapply.failed`) when the lists that are good are not the lists the rendered profile names (a list newly kept, or one that has ended and is still named). Only the TLS profile is written, and the signalling service is told to read it (`systemctl reload kamailio`, whose unit runs `osbc-crl reload`, which runs `kamcmd tls.reload` and fails unless the service says it read the profile; kamcmd exits 0 on a fault): calls in progress go on. A connection that is up keeps the context it was made with, so a peer that is connected when its certificate is revoked stays until the connection closes. This is never a restart. A load reads every certificate, key and CA file of the profile again, so one that was replaced since is in use from then on; whatever else the host would render differently since the last commit (a new license, a new password of a capture receiver) waits for the next commit. A license that has lapsed does not stop it. An operator's commit is a restart, as ever. The first attempt is at once (for each new reason), then after 10 minutes, then twice as long each time while the attempt leaves things as they were (10, 20, 40, 80 minutes), and after 6 attempts `tls.crl.apply.failing` says so and no more are made until the lists change. It runs in the background, one at a time, and not while a commit waits for its confirmation (an ended list is then still named, and its peers refused, until the confirmation or the revert).

## Signalling memory

`signalling.memory.high` and `.critical` are raised at 80% and 90% of the signalling service's shared memory (`shmem:real_used_size` against `shmem:total_size`, read by `osbc-sigstatus` every 30 s) and end below 75% and 85%, so
a use that hovers at a limit does not raise and clear an alarm each half minute. The size is the one the capacity profile sets (`SHM_MEMORY`). A reading that cannot be made while the service runs raises nothing and ends nothing (a service so short of memory that it cannot answer is seen as `signalling.counters.unknown` when its tables cannot be read either); the alarms end when the service is not running, which `signalling.down` reports. The detail names the percentage, not the bytes, so an alarm that stays raised is not written to disk every half minute. **Not done:** the load of
the worker processes: Kamailio keeps no count of busy workers to read; an overload shows as 503 answers, which is the next alarm on the list.

## Long calls and calls over a limit

No call is ended by the SBC because of its age, silence or a full trunk. `license.calls.full` (critical) is raised while the calls that are up reach a hard number (free tier, trial, lab); `calls list` shows them ([MAINTENANCE.md](MAINTENANCE.md#seeing-the-calls)).

`calls.long` (minor) is raised while a call is older than `timers.max_call_seconds`; its text names the Call-IDs. Look whether the call is real; if it is dead, end it with `api calls end` ([MAINTENANCE.md](MAINTENANCE.md#ending-one-call)). `calls.ringing.long` (minor) is raised while calls have rung for more than 10 minutes; its text says how many and from which source addresses. A queue may hold a 911 call that long: nothing is done to it. `calls.emergency.overlimit` (major) is raised when an emergency call was let in above a trunk's `max_calls` (counter `cac_exceeded_emergency`) or above the number of calls of a paid license (`license_exceeded_emergency`; its text names which), and held for as long as `emergency.refused` is: size the trunk or the license. A trunk's number never refuses a dialled 911 call or a strongly marked call to an emergency destination; the license's number does not under a paid license ([LICENSING.md](LICENSING.md)).

## Refused calls

`invite.refused` (major) is raised when `cac_refused`, `cps_refused` or `license_refused` rose between two looks of the management service (30 s apart): a trunk over its call limit or its rate of calls, or the SBC at the number of calls its license allows, which is lost traffic of a peer. `invite.ratelimited`
(minor) is the same for `rate_refused_source` (a source over `trusted_invite_per_sec`) and `rate_refused_global` (over `global_invite_per_sec`): a flood, which a spoofed source address in a UDP trunk's range can cause without being
the peer, so it is kept apart and does not hide the first. Both are held for 5 minutes after the last rise, and the detail names the counters that rose in the run and when it began (it does not change while the refusals go on, so the
alarm file is not written every half minute). Emergency calls have their own alarm, `emergency.refused`; `tls_gate_refused` is `trunk.tls`, `dns_refused` is `trunk.dns`. A counter that falls (a restart, or the script's reset at 2^30) counts in full; the first look sets
the baseline. Refusals of unknown sources (`unknown_invite_per_sec`) are not counted: they are the ban list's business.

## LoST routing

Only on a host with LoST routing ([LOST.md](LOST.md)); a host without it has none of these alarms and none of their metrics. **Where the state comes from:** `osbc-sigstatus` (the helper run every 30 s, above) asks the
sidecar on `127.0.0.1:8096` (`/healthz` and `/metrics`, loopback only, 2 s in all, no proxy, no redirect, at most 1 MiB, the text read strictly) and publishes the answer as the `lost` block of
`/run/osbc-sigstatus/status.json`; the management service decides the alarms from that block. The block exists only when `/etc/osbc-lost/osbc.json` does. It holds the health, the number of servers and of those unavailable,
the count of requests by outcome (a closed list of names; an unknown name is counted as `other`) and the histogram of times; it holds no location, no URI and no service URN. A status older than two minutes leaves these
alarms as they were, like the other alarms of the status. They end when LoST is no longer configured.

- `lost.unreachable` (major): the sidecar does not answer its health check ("the LoST sidecar does not answer"), or it answers and every server is unavailable ("every LoST server is unavailable"). Raised after three
  bad polls in a row and cleared after three good ones in a row (a poll is one reading of the status, about 30 s apart), so a sidecar that restarts, or a server that flaps, does not raise and clear an alarm.
- `lost.default_routing` (major): calls went to `default_trunk` because LoST could not answer. It is raised when one of these rose between two looks: the sidecar's outcomes `timeout`, `unreachable`, `server-error`,
  `redirect`, `bad-response`, `rejected` and `overload`, and the signalling service's counters `lost_default_noanswer` (no answer from the sidecar) and `lost_default_noworker` (every worker was waiting).
  Held for 10 minutes after the last rise, which is how it clears.
- `lost.unmapped_uri` (major): the outcome `unmapped-uri` rose: the server answered with a mapping whose URIs are not a configured trunk (a change at the PSAP's side, or a trunk that is missing here). Held for 30 minutes
  after the last rise. The alarm never names the URI: the sidecar does not export it, so look in the server's answer, the configuration and the sidecar's log.
- `msrp.text.declined` (major): the signalling service's counter `text_declined` rose: a call offered audio and MSRP text and was carried with the audio alone (the trunk does not take MSRP, the relay refused or did
  not answer, the far end declined the stream, or a text session ended under a call that went on). Counted once for a call. Held for 10 minutes after the last rise. See [MSRP](MSRP.md), "Audio with text beside it".
- `media.source.unexpected` (major), `media.source.changed` (warning) and `media.source.changed.emergency` (major, the same for an emergency call): `osbc-reaper` looks at every call once a minute and, when
  one is in doubt, a second time two seconds later ([NETWORK.md](NETWORK.md#where-media-may-come-from), which also says **what these alarms do not see**). The detail names up to three Call-IDs (emergency calls
  first; a character that is not usual in a Call-ID is shown as `?`), the number of calls and the time of the first; a call stays in it for 10 minutes after the last time, so the alarm does not come and go. First
  ask who the call was with: a party that is held to the wrong address by `media_source` raises `unexpected`, and is silent (with a relay that lists RTP sources, so does one that sends two streams at once, tones in a
  stream of their own for one). **With the relay this product ships, `unexpected` is raised only for a side held by `media_source` `learned` or `signalled`.** For `changed.emergency` ask the call taker at once whether the caller can still hear him: when he cannot, a hold and resume (a re-INVITE) gives the caller the audio back. When a run could not judge every
  call, the journal of `osbc-reaper` and the metric `osbc_media_source_watch_incomplete` say so.

**Why the alarms are aggregated:** a LoST server that is down sends every emergency call to the default trunk, and a minute of that is hundreds of calls. There is one alarm for each id, never one for a call, and its detail names the
reasons that rose in the run and when the run began, not the counts, so it does not change while the failures go on (a detail that changes is written to disk each time). A new run after the hold has its own start.
A counter that falls (the sidecar or the signalling service restarted) counts in full; the first look sets the baseline; a reading that failed is not a counter that fell. After a restart of the management service an alarm that
was raised is held for another full hold.

**Metrics only, no alarm:** the outcomes `no-location`, `bad-location`, `by-reference`, `routing-not-allowed` and `bad-service` (the caller or the policy caused them, and a call that carries no location is routed to the
default trunk as designed), `routed`, and the counters `lost_overflow_cac`, `lost_overflow_setup` and `lost_overflow_unavailable` ([MONITORING.md](MONITORING.md#lost-routing)).

## i3 logging

Raised when the configuration has `i3_logging`, from the status `osbc-i3log` writes (`/run/osbc-i3log/status.json`; counts and server names only) and the signalling service's counter `i3_dropped`
([I3-LOGGING.md](I3-LOGGING.md)). They end when the section is removed. While the status is missing or older than 30 seconds only `i3log.status.unknown` is decided; the others stay as they were.

- `i3log.server_unreachable` (major, one for each server): the last three attempts or more to reach it failed. A server with nothing to take is asked for
  its versions once a minute, so one that is gone shows before there is a call. It ends with the next delivery or answer.
- `i3log.events_lost` (critical): the spool or its intake dropped an event, one could not be built or handed over, or the signalling service did not copy a message. Held for 30 minutes after the last.
  The detail says what lost them. A caller can cause the signalling service not to copy (a message over 65000 bytes, or more than 50 a second of one
  call), so that cause alone may be an attack rather than a fault. The counts are since each service started: what they hold when the management
  service starts raises nothing.
  Events that the LoST sidecar could not make are not counted.
- `i3log.events_refused` (major, one for each server): events went to the quarantine (the server refused them, or they could not be read). Held for 30 minutes after the last.

## MSRP relay

Raised when the configuration has an `msrp` section, from the status `osbc-msrp` writes every 5 seconds (`/run/osbc-msrp/status.json`: counts and context names only; [MSRP.md](MSRP.md)). They end when the section
is removed. While the status is missing or older than 30 seconds only `msrp.status.unknown` is decided. The counts are since the relay started: what they hold when the management service starts raises nothing.

- `msrp.sessions.refused`, `msrp.connect.failed`, `msrp.tls.refused`: held for 30 minutes after the last. A peer can raise `msrp.tls.refused` with a bad certificate, but only one that the addresses of a session let connect.
- `msrp.sessions.high`: from 90% of `msrp.max_sessions` open until fewer than 80% are.
- `msrp.revocation.unchecked` (one for each context): the relay's own view of the lists, beside `tls.crl.*`, which is the installer's.

## Recording client

Raised when the configuration has a `siprec` section, from the status `osbc-siprec` writes every 15 seconds (`/run/osbc-siprec/status.json`: counters only; [SIPREC.md](SIPREC.md)). They end when the section is
removed. While the status is missing or older than two minutes only `siprec.status.unknown` is decided. The counts are since the service started: what they hold when the management service starts raises nothing.

- `siprec.unrecorded` (critical): an emergency call went on with no recording because no recording server answered, the media relay gave no copy, or recording may take no more media ports (counted once for each call), or because its recording stood and got nothing any more ([SIPREC.md](SIPREC.md#a-recording-that-loses-its-audio); counted each time). The journal of `osbc-siprec` names the call. The call itself was not touched. Held for 30 minutes after the last.
- `siprec.no_server` (major): a recording that an administrator asked for or the configuration asked for was not made (no server answered, the media relay gave no copy, the limit of recordings was reached, or the recording lost its audio). Held for 30 minutes after the last.
- `siprec.calls.not_recorded` (major): how many calls that are up **now** and are to be recorded are not, and how many of them are emergency calls (rounded down above 20). It holds while there is
  one: a call that was given up after its last try counts until it ends. A recording that gets nothing of its call's audio is none: the call counts until it is recorded again, which takes a few seconds when the recording server and the media relay work. The text says when the cause is that recording may take no more media ports ([SIPREC.md](SIPREC.md#tries-and-media-ports)). Do then: look at the recording
  servers and the journal of `osbc-siprec`; with the ports as the cause, at `osbc-dialog` and the number of calls. A call that has carried no audio since a takeover is not counted: there is nothing to record.
  It also says how many calls are recorded in a codec that the recording server did not take: the server gets the packets and may not be able to play them. Look at the codecs the recording server is set to take, and at `allowed_codecs`
  of the trunk ([SIPREC.md](SIPREC.md#the-codecs-the-server-takes)).
  A call that is in the list and cannot be looked up in three rounds (six seconds), or whose dialog is not the one the list names (another From-tag, two answered calls with one Call-ID, a From-tag that is not text), is counted:
  nobody avoids the recording without this alarm. When what kind of call it is cannot be found out, it is counted as an emergency call. The journal of `osbc-siprec` names it.
- `siprec.ports.unknown` (minor, a notice): the client cannot read the kernel's table of UDP sockets, so it does not know how many media ports are free. Calls are recorded, and recording still holds at most half of the ports, but
  it does not stop when few are free. `ports_unknown` in the status says the same. Do then: look at the sandbox of `osbc-siprec.service` (`/proc/self/net/udp` and `udp6`).

## SNMPv3 agent

Raised while the configuration has an `snmp` section, from the status the agent publishes ([MONITORING.md](MONITORING.md#snmpv3-polling)); they end when the section is removed, except `snmp.setup.failed`, which also says that the agent could not be stopped. None of them is about calls. While the status is missing or old only `snmp.status.unknown` is decided.

- `snmp.status.unknown` (minor): the agent does not say anything; it may not be running, or it was stopped because it refused its new configuration (then `snmp.setup.failed` comes too). The monitoring system gets no answer.
- `snmp.address.unavailable` (minor): the agent cannot listen on one of its addresses, or this node does not have the address. It tries again, and the alarm ends when it can. The address of the pair that the other node holds is not one of them.
- `snmp.users.missing` (minor): the password files of a user are not on this node, or cannot be used (shorter than 8 characters, with a space at the start or the end, or both the same). The user cannot ask this node; the others can. Upload the two files on this node: they are taken by themselves.
- `snmp.setup.failed` (minor): three attempts in a row to set up the agent failed, after a commit or an uploaded password file. The agent is stopped, or goes on as it was. The SBC goes on trying, at most half an hour apart, and the alarm ends when an attempt succeeds. A commit that waits for its confirmation is no failure: the set-up waits for it. Calls are not concerned. If it stays, give the detail of the alarm to the support.
- `snmp.auth.failed` (warning): an allowed source sent five or more messages in half a minute with a user or a password that the agent does not know, or without encryption. Held for 30 minutes after the last. An old password in the monitoring system is the usual reason. The address is not in the alarm.

## Call detail records

Raised from the status `osbc-cdr` writes every 5 seconds (`/var/lib/osbc-cdr/status.json`: counts and flags only; [CDR.md](CDR.md)) while the running configuration keeps records (the `cdr` section is not switched off). They end when it is. While the status is
missing or older than two minutes only `cdr.status.unknown` is decided. A call is never held up by any of them.

- `cdr.write.failing` (major): the store cannot be written (a full or failing disk) or the queue in the signalling service cannot be read. Finished calls wait in the queue for two minutes (one minute with less than 128 MB of shared memory); after that they are lost. Ends when a write works again.
- `cdr.records.lost` (major): records of calls are missing for good. The detail says how many since the alarm was raised, and why, each reason by itself:
  - *calls that ended with no data of the call on this node* (`cdr_unmade`): after a takeover, a call the other node could not tell this node about (the two were not connected when it was answered, or one ran an earlier release), or a call from before this node's signalling service was started again. These calls went through; only the record is missing;
  - *over the limit of records in a second* (`cdr_dropped`): more calls ended or were refused in a second than a record budget allows (the budgets come from the shared memory, see [CDR.md](CDR.md#how-a-record-is-made); a retransmitted INVITE of a refusal that has its record is not counted);
  - *waited in the queue for longer than it keeps them* (`cdr_expired`: two minutes, one minute with less than 128 MB of shared memory): `osbc-cdr` did not run or could not write; look for `cdr.write.failing` and `cdr.status.unknown` before it;
  - *entries of the queue that were not records*: a fault of the SBC. Send a support bundle.

  Held for 30 minutes after the last. The counts are since the services started: what they hold when the management service starts raises nothing.

## Logins and users

`auth.locked` (minor) is raised when a login or a change of the password is answered "locked" (five failed attempts for a name from an address, or too many from an address or for a name: [API.md](API.md)) and held for 20
minutes after the last such answer; it names no user and no address, which an attacker types (the audit log has them). An attacker who can reach the login can keep it raised by causing a lock every 20 minutes: a minor alarm that
stays up is acceptable, and the audit log has each lock.

`auth.users.changed` (major) is one alarm for each change of who can get in that went through: `users.create`, `users.update` (the new role is in the detail), `users.delete`, `users.reset` (a password set by an administrator), `users.sshkeys.add` and `users.sshkeys.remove` (the fingerprint is in the audit log), `console.keys.remove` (a key of osbcadmin) and
`tokens.create` (an API token, with its owner and role; its label and id are in the audit log). The key is the action, the user and the role, so a second change after the first was acknowledged is an alarm of its own that is sent, and
the same change again in the hold is not another alarm; at most 32 are kept (the oldest goes). Held 20 minutes, and the detail says who did what to whom and when. A refused change is in the audit log only. **Changes made on the host** with `osbc-api user create|reset|delete` run only while the service is stopped, so the service reads the audit log (in the background, once) and raises one alarm for each such change that went through (`cli.users.create`, `cli.users.reset`, `cli.users.delete`, actor `host:NAME`, the time of the record in the detail) that no earlier run has already said, however long the service was stopped (after the alarms are sent the service writes an `auth.host_users.checked` record into the audit log, and the next start alarms what was recorded after it, so a run that died before it could say anything loses nothing; a log with no such record gives the changes since the previous start); the hold runs from when the service could first say it. Only records of source `local` count. A log with no earlier start gives the changes within the hold. More than 31 changes are counted in one more alarm, and an alarm still in its hold is never dropped to make room. If the log does not verify, `auth.users.unchecked` (major) is raised and the log is read again after five minutes.

Both are in memory in the service: after a restart it keeps an alarm that was raised for another hold, with what it said. **Not covered:** a user made by editing the store directly, or a host command whose audit record could not be written after the change was made (the audit log is checked before the change): whoever has root on the host can do that.

## Disk space

`disk.high` (major) at 85% and `disk.critical` (critical) at 95% of a filesystem, one alarm for each of the watched directories (`state`: the state directory, with the audit log, the alarms, the users and the configuration;
`log`: `/var/log`). Each ends 5 points lower (below 80% and below 90%). The use is worked out as `df` does, in blocks and rounded up: what is used against what is used and what the service's user may still use (the blocks reserved for
root are not counted as free). The detail names the filesystem, its path and size and the limit that was passed, **not** the use, so an alarm that stays raised is not rewritten to a disk that is nearly full.

A filesystem that cannot be read is logged once (and once when it can be read again) and keeps the alarm it has for half an hour of readings, then the alarm ends: an alarm about a use nobody can see cannot be believed. **Limits:**
the alarm engine keeps its state in the state directory, so an alarm raised when that filesystem is already full (from under 85% to 100% between two readings) cannot be saved: the service logs that it "could not be kept", and
the alarm is not delivered; the high alarm at 85% is the one that is meant to be seen. A filesystem that is read-only by design (squashfs, an ISO image) reads as full; do not name one. A hung network filesystem would stop the
alarm round (the reading is not given a timeout), and the names of the watched filesystems are checked when the service starts (the engine's key rule). The path and size are in the alarm, which goes to every channel.

## When the state cannot be written

A full disk must not stop the alarm about it. A raise, a clear and a repeat are kept in memory, shown and delivered when the state file cannot be written, `alarm.state.unsaved` is raised (its detail says "no space left on the device" or "the state file could not be written", never a path), and the state is written at the next sync that can. An acknowledgement is refused while it cannot be kept. Host user changes are not marked as alarmed in the audit log until the alarm is on disk, so a restart in that time alarms them again. At every start the numbers of alarms and events (`seq`) continue 4096 after the last saved one, so that a number handed out while the state was not on disk does not mean another alarm after one restart (a second restart while the disk is still full starts from the same numbers again: receivers that remove duplicates by `seq` can drop an event then); the alarms and events not yet saved are lost with the restart.
