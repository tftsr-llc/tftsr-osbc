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
| `osbc_signalling_up` | gauge | | 1 while the signalling service runs, also while it waits for calls before a stop |
| `osbc_signalling_restarts_total` | counter | | restarts systemd made of the signalling service |
| `osbc_media_relay_up` | gauge | | 1 while the media relay of this host runs (only when there is one) |
| `osbc_calls_up` | gauge | | calls that are up, from the last listing of the dialogs (left out while that listing is older than 90 s). The standby of a pair has a copy of each call of the active node: a sum over both nodes must leave it out, `sum(osbc_calls_up unless on (job, instance) (osbc_ha_active == 0)) or sum(osbc_calls_up)`, as the prebuilt dashboards do. The part after `or` is for when only the standby is chosen or answers: its copies are shown then, not "No data". While the role of a node is not known, or it is just taking over, `osbc_ha_active` is missing and its calls are added: for that time (seconds in a switchover, longer when its HA service does not run) the sum can show the calls of the pair twice; "Calls up by node" shows each node |
| `osbc_signalling_quiesced` | gauge | | 1 while the signalling service refuses new calls (a quiesce), 0 while it takes them (left out when not known) |
| `osbc_signalling_memory_used_percent` | gauge | | the share of the signalling service's shared memory in use; at 100 calls fail (left out when it could not be read) |
| `osbc_media_relay_ports_used_percent` | gauge | | the share of the media relay's ports that are bound (left out when it could not be read, and on a host whose relay is elsewhere) |
| `osbc_media_source_unexpected_total` | counter | | calls in which audio came from another source than the side is held to, or, with a relay that lists RTP sources (not the shipped one), from more than one (alarm `media.source.unexpected`); left out when there is no current report |
| `osbc_media_source_changed_total` | counter | | calls whose far media address changed and nothing was signalled (alarms `media.source.changed` and `media.source.changed.emergency`) |
| `osbc_media_source_watch_incomplete` | gauge | | 1 when the last look did not judge every call (no time left, or more than 200 calls in doubt; emergency calls come first), else 0 |
| `osbc_ha_active` | gauge | | 1 while this node is the active node of its pair, 0 while it is the standby (only on a node of a pair whose role is known) |
| `osbc_ha_term` | gauge | | the term this node has in its pair: it grows with each change of the active node (only with `osbc_ha_active`) |
| `osbc_ha_media_compared` | gauge | | 1 while the media sessions of the two nodes are compared, 0 when it is not known whether the standby has the media of every call (only with `osbc_ha_active`) |
| `osbc_ha_media_missing_calls` | gauge | | calls that are up whose media the standby does not have: no audio after a takeover (only while they are compared) |
| `osbc_ha_peer_path_up` | gauge | `path` | 1 while heartbeats of the peer arrive on the path: `link` (the HA link) or `second` (the management network) (only with `osbc_ha_active`) |
| `osbc_signalling_counters_available` | gauge | | 1 while the counters could be read |
| `osbc_call_attempts_total` | counter | | new calls that reached this node; what counts is below ([Call attempts](#call-attempts)); from 0 with each start of the signalling service (left out when the counters could not be read, or while the service still runs the configuration of a release that did not count) |
| `osbc_signalling_events_total` | counter | `kind` | counters of the signalling service: `cac_refused`, `license_refused`, `license_exceeded_emergency` (a 911 call let in over the number of a paid license), `license_refused_emergency`, `cps_refused`, `rate_refused_source`, `rate_refused_global`, `tls_gate_refused`, `restart_refused` (new calls refused with 503 while a restart waits for those that ring), `dns_refused` (no address is known for the trunk's host name), `cac_refused_emergency`, `emergency_refused_cap`, `emergency_refused_source`, `emergency_guarantee_refused` (a call to 911 from a trusted source over the bound the guarantee has of its own), `tls_gate_refused_emergency`, `dns_refused_emergency` (refusals of emergency calls) and `emergency_admitted` (emergency calls let through: not a fault), `cac_exceeded_emergency` (a call to 911 let through over a trunk's `max_calls`: not a fault, but a reason to look at the cap), `preempt_early` and `preempt_established` (a regular call ended for an emergency call, the second counted when its BYE is sent: not a fault) and `preempt_failed` (an emergency call that no call could make room for) and `preempt_lastresort` (a call with a strong marker from a source that may not mark, ended because no ordinary call was left; a forged marker can cause it, so watch the rate) and `preempt_unregistered` (a regular call left out of the list of calls that may be ended, because no free number was found: it cannot be ended for an emergency call) and the like; they restart from zero with the service |
| `osbc_tls_trunk_addresses_verified` | gauge | `trunk` | addresses of a TLS trunk that showed a certificate naming it (0: none) |
| `osbc_lost_up` | gauge | | 1 while the LoST sidecar answers its health check (only with LoST routing) |
| `osbc_lost_servers` | gauge | | LoST servers configured (only when the sidecar's counters could be read) |
| `osbc_lost_servers_unavailable` | gauge | | LoST servers that calls are passing by (their circuit is open, or they are too slow) |
| `osbc_lost_requests_total` | counter | `outcome` | requests the sidecar answered, by outcome (a closed list: `routed`, `no-location`, `bad-location`, `by-reference`, `routing-not-allowed`, `bad-service`, `timeout`, `unreachable`, `server-error`, `redirect`, `bad-response`, `rejected`, `unmapped-uri`, `overload`, `bad-request`, `too-large`, `internal`, `other`); they restart from zero with the sidecar |
| `osbc_lost_request_duration_seconds` | histogram | `le` | the time the sidecar took to answer: `_bucket`, `_sum` and `_count` |
| `osbc_capture_sent_total` | counter | `feed` | messages copied to a capture feed (only with a capture feed); they restart from zero with the signalling service |
| `osbc_capture_dropped_total` | counter | `feed`, `reason` | copies a capture feed did not get, by reason (`queue`, `rate`, `size`, `down`) |
| `osbc_capture_errors_total` | counter | `feed` | failed sends to a capture feed |
| `osbc_capture_feed_down_events_total` | counter | `feed` | times a capture feed over tcp or tls was found unreachable or too slow |
| `osbc_msrp_up` | gauge |  | 1 while the status of the MSRP relay is current; the other `osbc_msrp_*` rows are absent when it is not (only with an `msrp` section) |
| `osbc_msrp_sessions` | gauge |  | text sessions open |
| `osbc_msrp_sessions_limit` | gauge |  | the most the relay holds |
| `osbc_msrp_sessions_opened_total` | counter |  | sessions opened; the relay's counters restart from zero with it |
| `osbc_msrp_messages_forwarded_total` | counter |  | requests passed from one side to the other |
| `osbc_msrp_timed_out_total` | counter |  | requests nobody answered in time |
| `osbc_msrp_dial_failed_total` | counter |  | connections the relay could not make to a peer |
| `osbc_msrp_refused_total` | counter | `reason` | refused connections, requests and sessions (`source`, `unknown`, `policy`, `rate`, `tls`, `full`) |
| `osbc_msrp_revocation_list_loaded` | gauge | `context` | 1 while the relay holds the revocation list of the context |
| `osbc_snmp_up` | gauge |  | 1 while the status of the SNMPv3 agent is current; the other `osbc_snmp_*` rows are absent when it is not (only with an `snmp` section) |
| `osbc_snmp_addresses` | gauge |  | the addresses the agent listens on |
| `osbc_snmp_messages_total` | counter | `result` | messages the agent got: `answered`, `refused` (a SET, or a source that is not allowed), `bad_auth` (a wrong user, password or security level), `limited` (over a limit), `dropped` (not SNMPv3, damaged, or a repeat of an old message); they restart from zero with the agent |
| `osbc_i3log_up` | gauge |  | 1 while the status of the i3 logging service is current; the other rows are absent when it is not (only with `i3_logging`) |
| `osbc_i3log_copies_received_total` | counter |  | copies of SIP messages the service received; its counters restart from zero with it |
| `osbc_i3log_events_submitted_total` | counter |  | events given to the spool |
| `osbc_i3log_copies_discarded_total` | counter | `reason` | copies and events that did not reach the spool (`not_marked`, `malformed`, `rejected`, `dropped`) |
| `osbc_i3log_events_lost_total` | counter |  | events the spool dropped |
| `osbc_i3log_spool_bytes` | gauge |  | size of the events waiting |
| `osbc_i3log_spool_budget_bytes` | gauge |  | size the spool may reach |
| `osbc_i3log_server_up` | gauge | `server` | 1 unless the last attempt to reach the Logging Service failed |
| `osbc_i3log_server_queue_events` | gauge | `server` | events waiting for it |
| `osbc_i3log_server_queue_bytes` | gauge | `server` | their size |
| `osbc_i3log_server_oldest_event_seconds` | gauge | `server` | age of the oldest |
| `osbc_i3log_server_delivered_total` | counter | `server` | events it took |
| `osbc_i3log_server_retries_total` | counter | `server` | failed attempts that were tried again |
| `osbc_i3log_server_refused_total` | counter | `server` | events it refused (kept in quarantine, or that could not be kept) |

## LoST routing

The metrics `osbc_lost_*` exist only on a host with LoST routing ([LOST.md](LOST.md)). `osbc-sigstatus` reads the sidecar's own health and counters (`127.0.0.1:8096`) every 30 s and publishes them in
`/run/osbc-sigstatus/status.json`; `GET /v1/metrics` (and so the InfluxDB and OTLP channels, which use the same function) shows what that status says, and a counter that could not be read is left out, not shown as zero. The
`outcome` label comes from the closed list above, never from a call: no location, URI or service URN is a label. In the InfluxDB and OTLP channels the histogram is written as the series `_bucket` (with `le`),
`_sum` and `_count`, each its own measurement or cumulative sum. The alarms and their clearing rules are in [ALARMS.md](ALARMS.md#lost-routing).

The signalling service's own counters arrive in `osbc_signalling_events_total{kind=...}` with the others (nothing selects them by name):

| `kind` | Meaning |
|---|---|
| `route_skipped` | a routing rule's destination could not take the call before anything was sent, and the call went to the next one |
| `route_failover` | a routing rule's destination did not answer, or answered a `failover_on` reply, and the call went to the next one |
| `route_failover_unavailable` | a move was needed and no destination left could take the call |
| `route_failover_unavailable_emergency` | the same, for an emergency call (alarm `emergency.refused`) |
| `dns_old_address` | a trunk did not take the call at the address its name moved to shortly before DNS fell silent, and the call went to the address before |
| `lost_overflow_cac` | the trunk LoST chose was full, and the call went to `default_trunk` |
| `lost_overflow_setup` | the chosen trunk (and its alternate addresses) answered 408, 500, 503 or 504, or did not answer, and the call went to `default_trunk` |
| `lost_overflow_unavailable` | an overflow was needed and was not possible: the default trunk was full, or its media settings differ from the chosen trunk's |
| `lost_overflow_unavailable_emergency` | the same, for an emergency call (it is counted with the emergency refusals: alarm `emergency.refused`) |
| `replay_too_large` | a call's first answer was larger than the trunk's `max_replay_body` and was refused |
| `replay_too_large_emergency` | the same, for an emergency call (alarm `emergency.refused`) |
| `sdp_too_large` | a message was refused because the media relay would have written more of its SDP than it can send ([SDP-LIMITS.md](SDP-LIMITS.md)). Ordinary equipment does not cause this: a count that rises is a faulty device or an attempt to harm the relay, and the log lines name the source |
| `sdp_too_large_emergency` | the same, for an emergency call (alarm `emergency.refused`) |
| `sdp_cut_emergency` | an emergency call had more media sections than the relay can be given and was carried with the first ones; the others were declined |
| `reply_tag_too_long` | an answer whose To-tag is longer than 1,024 characters was dropped |
| `lost_default_noanswer` | there was no answer from the sidecar, so the call went to `default_trunk` |
| `lost_default_noworker` | every `lost` worker was waiting, so the call went to `default_trunk` |
| `text_declined` | a call offered audio and MSRP text and was carried with the audio alone (alarm `msrp.text.declined`) |

`lost.default_routing` counts the last two with the sidecar's failure outcomes; the three `lost_overflow_*` counters are metrics only. They restart from zero with the signalling service, and a rate over a window
(`increase`, `rate`) copes with that.

## SNMPv3 polling

A monitoring system (NMS) can read the state of the SBC over SNMPv3. The agent only reads: there is nothing it can change, and every SET is refused. It is off until the configuration has an `snmp` section ([CONFIG.md](CONFIG.md#snmp-the-snmpv3-agent)). It is another thing than the `snmpv3` alarm channel, by which the SBC **sends** its alarms ([ALARMS.md](ALARMS.md)): use both, the channel to hear of a fault at once, the agent for the values and to see that the SBC answers.

### Setting it up

1. **Upload two password files** for the user on the Configuration page, at the `snmp` section (or on the Files page, area `snmp`): one for the authentication, one for the encryption. Each is a text file whose name ends in `.secret` with one password of 12 to 256 characters on one line; the two must differ. A file with a space at the start or the end of the password, or saved with a byte order mark, is refused at the upload. In a pair, upload them **on both nodes**: secrets are not copied from one node to the other.
2. **Fill in the section**: the addresses of the monitoring systems (`allowed_sources`) and the user with the two files. Save and commit.
3. **Download the modules** (below) and load them into the NMS.
4. **Add the SBC to the NMS**: the management address, UDP port 161, SNMPv3, security level **authPriv**, the user name, SHA-256 (or what the user's `auth` says) with the first password, AES-128 with the second.

To change a password, upload the file again under the same name, on each node: it is taken by itself within a minute, with no commit, and nothing else is changed by that. While a commit waits for its confirmation the password waits too. The new password then has to go into the NMS.

The agent has no version 1 or 2c, no community, no access without encryption, no MD5, SHA-1 or DES. It listens on the management link only.

### The MIB modules

| Module | What is in it |
|---|---|
| `OSBC-ALARM-MIB` | the notifications the alarm channel sends |
| `OSBC-STATUS-MIB` | the values the agent answers with |

Download them on the Configuration page at the `snmp` section, at an SNMPv3 channel of the Alarm channels page, with `osbc-cli show mib OSBC-STATUS-MIB`, or by `GET /v1/mibs/OSBC-STATUS-MIB`. They are also in the folder `mibs/` of the installation medium. Take them from the SBC you monitor: they carry the enterprise number that this SBC uses. Load both into the NMS (most have a page "Import MIB" or "MIB browser"). They need the standard modules SNMPv2-SMI, SNMPv2-TC and SNMPv2-CONF, which every NMS has. After an upgrade of the SBC, download them again if `LAST-UPDATED` changed.

### What the agent answers

The root of the table is the enterprise number, `1.3.6.1.4.1.68265` (TFTSR, registered with IANA); the status module is `1.3.6.1.4.1.68265.20`.

| Group | Objects |
|---|---|
| Node | `osbcVersion`, `osbcHostUptime`, `osbcHealth` (good, warning, critical, unknown), `osbcStatusAge`, `osbcTimeSynchronized` |
| Pair | `osbcPairConfigured`, `osbcPairRole`, `osbcPeerRole`, `osbcPeerState` (online, degraded, offline) |
| Calls | `osbcTakingCalls`, `osbcCallsUp`, `osbcCallsSettingUp`, `osbcCallAttempts` (Counter64) and `osbcCallAttemptsSince` (when it began to count: the start of the signalling service, so a value that changed means that the counter began anew), `osbcCallMemoryPercent`, `osbcMediaPortsPercent` |
| License | `osbcLicenseState`, `osbcLicenseMaxCalls` (0 is unlimited), `osbcLicenseExpires` |
| `osbcTrunkTable` | name, state (up, partly, down, notChecked), calls (only for a trunk with `max_calls`), the last time it was found up |
| Alarms | the active ones by severity, those nobody acknowledged, and `osbcActiveAlarmTable` (the newest 100: id, key, severity, title, time, acknowledged) |
| Host | `osbcCpuPercent`, memory (total, used, percent), `osbcDiskTable` |
| `osbcServiceTable` | the services of this node and whether each runs |
| `osbcCertificateTable` | name, use, end date, days left |
| Standard | the `system` group (SNMPv2-MIB), `ifTable` and `ifXTable` (IF-MIB, 64 bit counters), `snmpEngine` and the `usmStats` counters |

A value that is not known is left out (the NMS shows "no such instance") or is `unknown`, never a zero. The management service writes the values about every 5 seconds from what the overview page and the metrics have; those of the signalling service (calls, trunks, attempts) are read there every 30 seconds, the calls of the trunks with `max_calls` every minute; without the `snmp` section what only the agent shows is not read at all. A poll makes no work for the signalling service, however often it comes. **Poll once a minute; faster than every 30 seconds shows nothing new.** Values older than a minute are not answered, `osbcHealth` is then `unknown` and `osbcStatusAge` says how old they are.

No caller data, no address of a trunk and no secret is in it. The details of an alarm are not in the table (they can hold an address): the NMS shows the title and the key, which can be the name of a trunk. The key of an alarm about users (`auth.*`) is left out, because it names an administrator.

### A pair

**Enter both nodes in the NMS, each with its own management address.** Each answers for itself: its role, its calls, its alarms, its disks. A standby is healthy with `osbcTakingCalls` = no. An active node says no for the seconds in which it waits before a restart, when it takes emergency calls only. Its `osbcCallsUp` counts the copies it has of the active node's calls, so do not add up both nodes.

Do not poll the shared management address (`ha.management_vip`) in place of the nodes: a dead standby would not be seen. The agent does not answer there unless `shared_address` is on. If it is, the **active** node answers with its own engine ID. An SNMPv3 manager remembers one engine ID, boots and time for an address, so after a takeover it meets another engine there. It must find the engine again: some do that by themselves, others report "unknown engine ID" or "not in time window" until the device is discovered again. Both nodes do not share one engine ID, because RFC 3411 wants it to be unique and because the count of boots and the time of two nodes cannot be the same: a manager would take one of them for a replay.

The engine ID is made once for each node, when the agent starts for the first time, and stays over restarts and upgrades. A node that is installed anew gets another one, and the NMS has to discover it again. **Install each node from the ISO or the image, and do not copy a node that was started before.** The agent knows its machine by the ID of the operating system. An installation makes a new one at its first start; most copies of a virtual machine keep the old one. Two such nodes have the same engine ID, and the NMS takes one for the other. There is no OSBC command that gives a copy a new ID: install the copy anew. **After a machine was set back to an earlier snapshot of itself**, the count of its starts is behind what the NMS remembers. It then reports "not in time window" until the device is discovered again.

### Thresholds that are worth an alert

| Value | Alert | Why |
|---|---|---|
| no answer for 3 polls | critical | the node, its management network or the agent is down |
| `osbcHealth` | critical (4): page; warning (3): look today; unknown (1) for 5 minutes: major | the one value to watch if there is only one |
| `osbcPairRole` of both nodes | not exactly one `active` for 2 minutes: critical | no node, or two, take the calls |
| `osbcPeerState` | offline: critical; degraded: major | there is no second node to take over, or one path is lost |
| `osbcTakingCalls` on the active node | no for 5 minutes outside a maintenance: critical | new calls are refused |
| `osbcTrunkState` | down for 2 minutes: critical; partly: minor | calls to it fail, or have less to fall back on |
| `osbcCallMemoryPercent` | 80 / 90 | at 100 calls fail |
| `osbcMediaPortsPercent` | 80 / 90 | with no ports left a call has no audio |
| `osbcCallsUp` against `osbcLicenseMaxCalls` | 80% / 95% (not when it is 0) | more calls are refused |
| `osbcDiskPercent` | 85 / 95 | the SBC raises its own alarms at the same values |
| `osbcCpuPercent` | 80 for 5 minutes | a trend, not a fault |
| `osbcTimeSynchronized` | false for 15 minutes: major | records and certificates need the right time |
| `osbcCertificateDaysLeft` | 30 / 7 | an ended certificate stops the peers |
| `osbcLicenseState` | grace or expired: major | |
| `ifOperStatus`, `ifHCInOctets`, `ifHCOutOctets`, `ifInErrors` | down; the share of the link's speed | |

### If the NMS gets no answer

- **A timeout**: the address of the NMS is not in `allowed_sources` (the firewall drops it, with no answer), the port differs, or it asks the shared address while `shared_address` is off. Look for the alarms `snmp.status.unknown` and `snmp.address.unavailable`.
- **"Unknown user name", "wrong digest", "decryption error"**: the user, the protocol or a password differs. After several of them the alarm `snmp.auth.failed` is raised.
- **"Unsupported security level"**: the NMS asks without encryption. It must be authPriv.
- **"Not in time window"** that does not end: the NMS holds an old engine of this address. Discover the device again.
- **It answered with the old password after a new one was uploaded**, or a change of the section has no effect: look for the alarm `snmp.setup.failed`. The SBC goes on trying by itself.
- The alarm `snmp.users.missing` names the users whose password files this node does not have, or that cannot be used.

**Limits.** Each user gets answers to 500 messages in a second, and 10 reports of the time in a second. What nobody authenticated (discovery, a wrong password) is held apart: 10 reports a second for a source and 50 in all. More is dropped with no answer. So somebody who sends with the address of the NMS does not lock out an NMS that knows the engine already, up to 20000 messages a second in all, which is where the agent stops checking. **A first discovery is not protected in this way:** nobody can authenticate it, so during such a flood it can stay without an answer. Discover the device when the flood is over.

The firewall lets in 1000 new senders in a second for IPv4 and as many for IPv6 (a sender is an address with a port), so that a flood cannot fill the connection table that the calls need too. A sender that got an answer is not counted again until it has been silent for some minutes. This is far more than an NMS needs, also one that takes a new port for each request. But during a flood of new senders, an NMS that takes new ports or polls only every few minutes can miss answers.

**Upgrade and rollback.** An SBC that goes back to a release without the agent removes the file with the passwords of its users; the files that were uploaded stay. The engine ID and the count of starts are kept, so the NMS goes on. An older release that does not know the section cannot run a configuration with it: a node that goes back to its earlier release also gets the configuration it had then, without the agent. While the two nodes of a pair have different releases the configuration is frozen, so add the section when both are upgraded.

## InfluxDB

An `influxdb` channel in the alarm channels file ([ALARMS.md](ALARMS.md)) writes the alarm events, and with `metrics_every_seconds` the metrics above,
to an InfluxDB 2 server over HTTPS (the write API, a token read from a file, the server's certificate checked): the same metrics as points, one
for each series, named as in the table, with their labels and `host` as tags and the number as the field `value`. Telegraf is not needed. Grafana
can read the same data from InfluxDB (Flux: `from(bucket: "osbc") |> range(start: -6h) |> filter(fn: (r) => r._measurement == "osbc_alarms_active")`).

## OpenTelemetry (OTLP)

An `otlp` channel in the alarm channels file sends the alarm events as log records and, with `metrics_every_seconds`, the same metrics as OTLP
metrics (gauges, and cumulative monotonic sums for the counters) to a collector's OTLP/HTTP endpoint over HTTPS, in the JSON encoding, with an optional
bearer token. Point a collector's `otlp` receiver (HTTP, port 4318) at it and export from there to whatever you use.

## Shipping the journal (OpenTelemetry, Elasticsearch/Kibana, Loki)

The metrics, the alarm events and the audit log have their own channels above. The system logs (the systemd journal: the signalling service, the media relay, the
management service, the kernel, sshd, sudo) are shipped by `osbc-logfwd` (`osbc-logfwd.service`), an optional service that sends the journal to an OpenTelemetry
Collector as OTLP logs (OTLP/HTTP, JSON encoding, HTTPS only, the server's certificate always checked, an optional bearer token, an optional client certificate).
The collector exports them to Elasticsearch (Kibana), Loki or anything else it has an exporter for. The service is in the image and enabled, and does nothing until
`/etc/osbc-logfwd/logship.json` exists (the unit has `ConditionPathExists`).

**Privacy.** The journal holds whatever the programs write: SIP addresses and numbers (callers and callees), usernames, IP addresses, and, when a program has a bug or a debug level is on, secrets. Everything at or above `min_priority` leaves the machine. Point it only at a collector you control, over
TLS (there is no plain HTTP option), keep the token and the collector's storage as protected as the journal itself, and lower the amount with `min_priority` and `units`.
It is not a replacement for the audit log forwarding (OPERATIONS.md): the journal can be changed by root on this machine, a copy elsewhere is what makes it evidence.

### Setting it up

Put `logship.json` and the files it names (the authority of the collector, the token, a client certificate) in the top folder of a USB medium (FAT), and in the
[console](CONSOLE.md) of the SBC:

```
logship install usb
logship show
show logs logfwd
```

The files are put into `/etc/osbc-logfwd` with the right owner and mode, whatever folder the document names; the settings are checked, and refused ones leave the earlier ones in
place. The token has letters, digits and `- . _ ~ + / =` only. `logship off` ends the sending and deletes the settings and the token. Erase the medium afterwards.

`/etc/osbc-logfwd/logship.json`, read with the rules of the other configuration files (a plain file, not a link, not writable by group or others, at most 64 KiB, one
JSON document, a key it does not know is an error). The files it names follow the rules of the alarm channels ([ALARMS.md](ALARMS.md)): plain files, no links, not writable
by group or others, and the token and the client key readable by their owner only (mode 0600, owned by `osbc-logfwd`).

| key | default | |
|---|---|---|
| `url` | required | the collector, `https://host:4318` (a path prefix is allowed); the records go to `<url>/v1/logs`. No user name, query or fragment |
| `server_name` | the host of `url` | the name the collector's certificate must be valid for |
| `ca_file` | the system's authorities | the authorities that sign the collector's certificate |
| `cert_file`, `key_file` | none | a client certificate (mTLS); both or neither |
| `bearer_file` | none | a file with a bearer token, sent as `Authorization: Bearer ...` |
| `min_priority` | `6` | the least important entries shipped, as a syslog priority: 0 emergency, 3 error, 4 warning, 5 notice, 6 info, 7 debug. `6` ships everything but debug; `4` warnings and worse |
| `units` | all | only these units (`["kamailio.service", "rtpengine.service", "osbc-api.service", "sshd.service"]`); each a unit name of letters, digits and `: _ . @ -`. Kernel messages have no unit: leave `units` out to get them |
| `from_start` | `false` | at the first start (no saved position) ship the whole journal; otherwise only what is written after the start |
| `batch_size` | `200` | the most entries in one request (1 to 2000; a request is also closed at 1 MiB) |
| `batch_seconds` | `5` | the longest an entry waits for its batch to fill (1 to 300) |

A record carries: the time of the entry, the severity (priority 0-1 FATAL 21, 2 ERROR2 18, 3 ERROR 17, 4 WARN 13, 5 INFO2 10, 6 INFO 9, 7 DEBUG 5), the message as the body, and the
attributes `systemd.unit`, `syslog.identifier`, `process.pid`, `journal.transport`, `journal.boot_id`, `journal.hostname`, and the fields journald sets itself and a sender cannot choose (`process.executable.name`, `process.executable.path`, `journal.uid`, `journal.gid`: use them to tell a real `sshd` from a message that only claims to be one). Only the system journal is read (`journalctl --system`), not the users' own; the resource has `service.name` = `osbc`,
`host.name` and `service.version`. A message that is not text (journald gives it as bytes) is shipped as text with the bytes that are not UTF-8 replaced; a message over 64 KiB is
cut and ends in `[truncated]` (and the record has `log.truncated`); other fields are cut at 1 KiB. Newlines and quotes are carried in the JSON as they are. The journal cursor is not shipped.

What is **not** shipped: entries below `min_priority` or outside `units`; `/var/log/secure`, the audit log (it has its own forwarding) and files other than the journal; an entry of more than
4 MiB in `journalctl`'s output (dropped and counted); an entry the collector refuses itself (HTTP 400, 413 or 422), which is dropped and counted after the batch has been cut down to it.
The saved position is `/var/lib/osbc-logfwd/cursor` and the status `/var/lib/osbc-logfwd/status.json` (the last success and error, the counts shipped and dropped; no message).
Remove `cursor` to start again from the end of the journal (or from the start with `from_start`).

**When the collector is away.** A batch is sent again after 1 s, 2 s, 4 s and so on up to 60 s until the collector answers 2xx, and the saved position moves only then. Meanwhile
nothing more is read: `journalctl` waits on its pipe, so the shipper holds one batch in memory (at most 1 MiB) however long the outage is, and what the collector missed is read
from the journal afterwards. The journal itself limits what can be caught up: entries that the journal's size or age limit removes during a long outage are gone ([SYSTEM-REQUIREMENTS.md](SYSTEM-REQUIREMENTS.md#logging)).
Delivery is at least once: after a crash or a stop between the collector's answer and the saved position, the last batch (at most `batch_size` entries) is sent again; Elasticsearch gets duplicates
unless you derive the document id (a collector `transform` processor) from `journal.boot_id`, the time and the message.

**The network.** The service connects out to the collector's HTTPS port (TCP 4318 in the example) and listens on nothing. The SBC's own nftables rules filter incoming traffic only (no output chain), so the
host's outbound HTTPS is not blocked by the appliance; if a firewall in front of the machine filters outbound traffic, allow the management network's address of the SBC to the collector on that port.
(The unit limits the service to `AF_INET`, `AF_INET6` and `AF_UNIX` and forbids binding; systemd cannot limit a service to one destination port.)

### A minimal OpenTelemetry Collector (contrib) configuration

An example, to be adjusted to the version of the collector you run (check the README of each component; it was not run against a live collector for this document).

```yaml
extensions:
  bearertokenauth:                  # the collector checks the token osbc-logfwd sends
    token: "${env:OSBC_LOGS_TOKEN}"
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
        tls:
          cert_file: /etc/otelcol/tls/server.crt
          key_file: /etc/otelcol/tls/server.key
        auth:
          authenticator: bearertokenauth
processors:
  batch: {}
exporters:
  elasticsearch:                    # Kibana reads the index
    endpoints: ["https://elasticsearch.example.org:9200"]
    api_key: "${env:ELASTIC_API_KEY}"
    logs_index: osbc-logs
  otlphttp/loki:                    # the alternative: Loki's native OTLP endpoint
    endpoint: https://loki.example.org:3100/otlp
service:
  extensions: [bearertokenauth]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [elasticsearch]    # or [otlphttp/loki], or both
```

The matching `logship.json`: `{"url": "https://otel.example.org:4318", "ca_file": "/etc/osbc-logfwd/ca.pem", "bearer_file": "/etc/osbc-logfwd/token", "min_priority": 5}`.
In Loki the resource attributes `service.name` and `host.name` become labels; `systemd.unit` is promoted with Loki's `otlp_config` if you want it as a label. In Kibana, `service.name: osbc` and
`systemd.unit` find a service. Follow-up (not in this release): the management API does not show the shipper's status yet; look at `show logs logfwd` in the console.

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
      - alert: OsbcLostSidecarDown
        expr: min(osbc_lost_up) == 0
        for: 2m
        labels: {severity: page}
      - alert: OsbcLostEveryServerUnavailable
        expr: min(osbc_lost_servers_unavailable >= osbc_lost_servers and osbc_lost_servers > 0) > 0   # alarm lost.unreachable
        for: 2m
        labels: {severity: page}
      - alert: OsbcLostDefaultRouting   # alarm lost.default_routing: calls went to the default trunk because LoST could not answer
        expr: |
          sum(increase(osbc_lost_requests_total{outcome=~"timeout|unreachable|server-error|redirect|bad-response|rejected|overload"}[10m]))
          + sum(increase(osbc_signalling_events_total{kind=~"lost_default_noanswer|lost_default_noworker"}[10m])) > 0
        labels: {severity: page}
      - alert: OsbcLostUnmappedURI   # alarm lost.unmapped_uri
        expr: sum(increase(osbc_lost_requests_total{outcome="unmapped-uri"}[30m])) > 0
        labels: {severity: page}
      - alert: OsbcLostOverflow   # the chosen trunk was full or did not answer: calls went to the default trunk, or could not
        expr: sum(increase(osbc_signalling_events_total{kind=~"lost_overflow_cac|lost_overflow_setup|lost_overflow_unavailable"}[10m])) > 0
        labels: {severity: ticket}
      - alert: OsbcLostSlow
        expr: histogram_quantile(0.95, sum by (le) (rate(osbc_lost_request_duration_seconds_bucket[10m]))) > 1
        for: 10m
        labels: {severity: ticket}
      - alert: OsbcEmergencyCallRefused
        expr: sum(increase(osbc_signalling_events_total{kind=~"cac_refused_emergency|license_refused_emergency|emergency_refused_cap|emergency_refused_source|emergency_guarantee_refused|tls_gate_refused_emergency|dns_refused_emergency|lost_overflow_unavailable_emergency|route_failover_unavailable_emergency|replay_too_large_emergency|sdp_too_large_emergency"}[10m])) > 0
        labels: {severity: page}
```

## Call attempts

`osbc_call_attempts_total` is what a calls-per-second (CPS) figure is made of: `rate(osbc_call_attempts_total[5m])`, the panel "Call attempts (per second)" of **calls and capacity**, built in and for Grafana. The signalling service adds one for each:

- **new INVITE** (no tag in the To header: a re-INVITE inside a call is not a new call), emergency calls included,
- **from a trusted source**: a trunk's address or an allowed source. An INVITE from any other address is answered 403 (and its sender banned past a limit) and is not counted, so a scanner on the internet does not look like traffic,
- **whatever becomes of it.** It is counted before any limit: a call refused for the rate limits, a trunk's cap, the license or a quiesce is an attempt too. So is a malformed INVITE of a trusted source.

A retransmission is not counted again: neither one of a call that has its transaction, nor one that comes while the call still waits for the media relay or the LoST sidecar. One case is: a caller that did not get the refusal of its call (a lost packet) and sends the INVITE again, because nothing is kept of a refused call. A call that forks to several trunks or goes to an alternate is one attempt.

The metric has no label, so nothing a caller sends can add a series. The count costs one entry in a table in shared memory, the way emergency calls and refusals are counted already, and the call goes on if that cannot be written. Each node of a pair counts the calls that reached it; the counter is not copied, so the sum over both nodes is right.

The counters are published every 30 seconds, so the finest rate is an average over 30 seconds: a shorter burst is seen in the refusals of the rate limits, not here.

## Built-in charts

The Dashboards tab of the Metrics page draws the five dashboards (overview and health, calls and capacity, signalling and media relay, alarms, the HA pair) as charts in the page itself. Nothing else is installed: no Prometheus, no Grafana. Each chart mirrors a panel of the Grafana dashboard of the same name (same title, unit and series); a test keeps every chart's metric one that the Grafana dashboard queries.

**What is kept.** `osbc-api` samples the metrics every 15 seconds by calling the same code that writes `GET /v1/metrics` (it does not scrape itself over HTTP), keeps only the series the charts need (an allowlist of metrics, and of the one label each is split by: `severity`, `kind`, `outcome`, `channel`, `trunk`, `path`), and holds them in two ring buffers for each series:

| Range | Resolution | Points | Covers |
|---|---|---|---|
| Last hour | 15 seconds | 240 | the last hour |
| Last 24 hours | 5-minute averages | 288 | the last day |

Gauges are kept as they are; counters are kept as a rate per second computed between two readings (the signalling service's counters are published every 30 seconds, so a rate stands for two samples; a counter that goes down was reset, for example by a restart of the signalling service: that interval is a gap, not a spike). Charts of "per hour" are that rate times 3600. Derived series made from others of the same sample: the share of the license in use, the license limit (when there is one), the lag of the audit forwarding, "takes new calls" and the alarms in all. Two texts (the license state and the version) are kept as the last value. Not charted: the Grafana tables of the active alarms and the per-alarm timelines (alarm ids are not kept in the history; see the Alarms page), the LoST 95th percentile answer time, the "by node" panels (a node keeps only its own numbers), and the changes of role per hour (the HA dashboard shows the term instead).

**Memory is bounded.** At most 256 series, at most 32 values of one label for one metric, a label value only of letters, digits and `_ . : -` up to 64 characters, and a metric or label that is not on the allowlist is dropped. A series that has had no value for a day leaves. The numbers take at most 256 x (240 + 288) x 8 bytes, about 1.1 MB, plus a few tens of kilobytes for names. Nothing else grows: an answer holds at most 40 panels, 40 series each and 300 points each in the page's reading of it.

**It starts empty.** Nothing is written to disk. A restart of `osbc-api` starts the history empty, and the page says so ("history starts when this service starts"). In an HA pair each node samples itself; the unified management interface reads the node it lands on (the active node), so after a switchover the new active node shows less history than the old one had. The times are UTC.

**The demo history.** A fresh or restarted service has no history, so the charts are empty for a while. With `monitoring.demo_history` set to `true` in the configuration ([CONFIG.md](CONFIG.md#monitoring-wheres-the-operators-grafana-is)) the service fills the history of every chart of the five dashboards with generic **example** numbers: a day of 5-minute averages and an hour of 15-second points that end at the moment it is turned on (a daily wave of calls, a license limit, a few refused calls in two bursts, slowly drifting memory and ports, a few steps of the alarms, one restart, a constant HA term, and so on; made from fixed formulas, not random, so the same moment gives the same curves). It is never on by default and it is never mistaken for a measurement: the Dashboards tab shows a notice at the top ("Example data: the history before HH:MM UTC is generic demo data, not measured on this SBC. Turn it off with monitoring.demo_history."), each chart marks where the example part ends with a dashed line labelled "demo | measured", and `GET /v1/metrics/history` says it in `demo_until`. Real samples keep being taken as usual and continue after the example part (there may be a gap of up to one sample). If the history already holds real samples when it is turned on, the example numbers are put in front of them and the real ones are kept as they are. Turning it off takes the example numbers out at the next sample (within 15 seconds) and keeps what was measured. The numbers are in the history of the charts only: they are never in `GET /v1/metrics`, the Prometheus, OTLP and Influx exports, the alarms or the counters, and they count against the same caps as real series (256 series, 32 values of a label). The history is node-local like the rest of it, so on a pair each node shows its own. Example names of trunks and channels start with `demo-`. The tiles (the state now: up, takes new calls, calls up, the HA node) never show an example value, only measured ones; the legend of a chart (last, lowest, highest) counts the measured part only, and the cursor readout of an example point starts with "Example data".

**Permission and API.** `GET /v1/metrics/history?dashboard=<uid>&range=1h|24h` needs `status.read`; see [API.md](API.md). The page refreshes every 15 seconds while the tab is open, and stops when another page is shown.

## Grafana (optional)

Grafana is not needed for the charts above. If you run one, the same dashboards can be imported into it, and shown in the management interface in a frame next to the built-in charts.

### The prebuilt dashboards

Five dashboards are built into the program (`internal/dashboards/files`, not editable at run time): **overview and health** (`osbc-overview`), **calls and capacity** (`osbc-calls`: calls up against the sessions the license allows, the call attempts per second, the calls refused and why, the memory and the ports calls use), **signalling and media relay** (`osbc-signalling`), **alarms** (`osbc-alarms`) and **the HA pair** (`osbc-ha`: who is active, the term, the heartbeat paths). Download them from the management interface (Metrics, Dashboards) or with `GET /v1/dashboards/{uid}` (`status.read`), and import each into Grafana (Dashboards, New, Import, Upload JSON file); pick the Prometheus data source that scrapes the SBC when it asks for `DS_PROMETHEUS`. The uids are fixed, so a later import of a newer file replaces the dashboard. A variable **SBC node** (the `instance` label) filters one node of a pair.

They are made only of the metrics in the table above; a test fails when a query asks for a metric the exporter does not declare, when `rate()` or `increase()` is asked of a gauge, or when a counter kind is not in this manual. The dashboards show the calls that are up, the call attempts per second and the refusals per second by reason.

### Grafana dashboards in the management interface

With `monitoring.grafana_url` set, the Dashboards tab of the Metrics page offers a choice, Built-in charts (the default) or Grafana, and shows the Grafana one in a frame; without it only the built-in charts are offered, and the setup help, the downloads and the scrape job are in a closed section below them. The frame is used when `monitoring.grafana_url` is set ([CONFIG.md](CONFIG.md#monitoring-wheres-the-operators-grafana-is)). Grafana must allow being framed (`allow_embedding = true` in `grafana.ini`), and the browser must be able to see it: sign in to Grafana in the same browser, or allow anonymous viewing with the Viewer role. When Grafana is on another site than the management page, its session cookie needs `cookie_samesite = none` (and https), or the frame shows Grafana's sign-in page. Prometheus must scrape this SBC with the job given above (the tab prints it for this SBC); the data source of the imported dashboards is the one that does.

### The older single dashboard

Import `docs/grafana/osbc-dashboard.json` (Dashboards, Import) and pick the Prometheus data source that scrapes the SBC. It shows the alarms
(counts, the active ones, by severity), the state of the signalling service and the media relay, the refused calls, the verified addresses of the
TLS trunks, restarts, the audit forwarding lag, the license and the state of the alarm queue. A test keeps it to the metrics the service exposes.
