# Capture feed (a copy of SIP and RTCP statistics for a troubleshooting receiver)

The `capture` section sends a copy of the signalling, and the RTCP statistics of the media relay, to one or more receivers that speak HEP (the Homer Encapsulation
Protocol, version 3; version 2 where asked for). The names in the configuration, the metrics and the alarms are generic: nothing is named after one product.

Receivers known to take HEP v3: Homer (heplify-server, SIPCAPTURE), the Kamailio `siptrace` and `sipcapture` modules, OpenSIPS `sip_capture`, Wireshark (through its HEP
dissector), and Sipgrep and other tools that decode HEP. Anything that decodes HEP v3 over UDP, TCP or TLS will do.

It is not a paid feature: it carries no license gate (it neither places nor routes calls, and it is a diagnostic tool). It is **off** unless the section is there.

## Configuration

```json
"capture": {
  "feeds": [
    {
      "name": "ops",
      "type": "hep",
      "address": "203.0.113.20:9060",
      "transport": "tls",
      "tls_context": "capture-ca",
      "sip": true,
      "rtcp": false,
      "include_bodies": false,
      "capture_id": 2001,
      "auth_key_file": "/etc/osbc-capture/ops.secret",
      "interface": "eno3.100",
      "max_pps": 1000
    }
  ]
}
```

| Key | Meaning |
|---|---|
| `name` | A name of 1 to 32 lower case letters, digits or `-`, starting with a letter (up to 4 feeds). It names the metric label, the alarm and the TLS profile. |
| `type` | `hep` (the only one so far). |
| `address` | `host:port` (port 9060 when omitted). An IP address (IPv6 in brackets) or a host name. **A feed that carries `rtcp` must be an IP address**: the media relay resolves its receiver when it starts and does not start when that fails, which would take the media of every call down. The configuration is refused otherwise. |
| `transport` | `udp`, `tcp` or `tls` (default `tls`). Anything else is refused when the configuration is checked. |
| `insecure_plaintext` | Must be `true` for `udp` and `tcp`: the copy then travels in the clear (headers and, with `include_bodies`, the media description and the location). The same acknowledgement as `insecure_http` of `lost`. |
| `tls_context` | A context of `tls_contexts[]` whose CA file verifies the receiver (chain verification; the receiver's name is checked when the address is a name). Required with `tls`. |
| `sip`, `rtcp` | What the feed carries. At least one. |
| `include_bodies` | **Default false.** See below. True needs `tls`: the location and the media of an emergency call are never sent in the clear. |
| `hep_version` | 3 (default) or 2. Version 2 has a 16-bit id, no password, and goes to one receiver only. |
| `capture_id` | The agent id the receiver shows (1 to 2147483647). Optional; one value for all the SIP feeds (the module has one). |
| `auth_key_file` | (tls only) Path of a file with the receiver's password (a `.secret` file directly in `/etc/osbc-capture/`; a feed with a password carries no `rtcp`, the media relay cannot send one). Optional. |
| `interface` | The name of an `interfaces[]` link (role `management` or `service`); the firewall lets this feed leave by that link only. |
| `max_pps` | Copies a second the feed takes (default 1000, at most 20000). Over it, copies are dropped and counted. |
| `allow_local` | Allows a loopback or link-local receiver (for a collector on the same host). Without it, loopback, link-local and the cloud metadata address are refused. |

## Privacy: `include_bodies`

With `include_bodies` false (the default) the copy carries the **headers only**: the SDP (addresses and ports of the media) and the PIDF-LO (the caller's location) never
reach the feed. The message the SBC sends and receives is never changed: the copy is cut from a separate buffer. If the body cannot be told safely (the buffer is empty
or does not hold the header terminator) the copy is **withheld**, not sent whole. `include_bodies` true sends the whole message and is a decision for the operator: a
911 location is personal data.

## What the software can and cannot do

| | Kamailio 6.1.5 `siptrace` | RTPEngine 26.3.1.5 |
|---|---|---|
| Transports | udp, tcp, tls (TLS verified against the CA of the context; checked in the integration suite) | udp, tcp (no TLS) |
| Receivers | any number (the SBC runs one sender process per feed) | **one** |
| Version | 3, or 2 | 3 |
| Password | yes (`auth_key`, one value for all) | none |
| Content | SIP, headers only or whole | RTCP statistics (HEP payload type RTCP, correlated by the SIP Call-ID) |

- An RTCP feed over `tls` is refused: RTPEngine cannot do it. Only one feed may carry `rtcp`, over a media relay on this host.
- The SBC's own replies generated in the script (`sl_send_reply`, for example a 100 or a 403 to the caller) are not in the copy: the module does not see them.
- DMQ messages between a pair are not copied.
- A copy longer than 8 KB is not sent (it is counted as a `size` drop).

## What happens when a feed is dead or slow

A feed never delays or drops a call. SIP copies go into a bounded queue (512 copies, at most 4 MB of shared memory a feed) and a process of its own per feed sends them; a connection that blocks holds that process
only. Every 5 s the process asks a TCP or TLS feed whether it can be reached (a connect, or a handshake that verifies the certificate); while it cannot, the copies are
dropped and counted (`down`). A send that fails or takes 1 to 2 seconds of the clock is the same. The counters: `osbc_capture_sent_total`, `osbc_capture_dropped_total{reason}`,
`osbc_capture_errors_total`, `osbc_capture_feed_down_events_total`, per feed (see [MONITORING.md](MONITORING.md)). The alarms (see [ALARMS.md](ALARMS.md)):
`capture.feed_unreachable` (tcp and tls, and a feed whose password file is missing on this host) and `capture.feed_dropping` (counted drops, and the only signal a UDP feed has: UDP says nothing of a receiver that is gone). The queue is counted before a copy is added: when it holds 512 copies the new one is dropped and counted (`queue`); the sender of a feed is one process. Its timer (`rtimer`) sleeps a tenth of a second after each run, and a run takes what the queue holds for up to half a second (80 turns of 80 copies at most, so that no script loop reaches the 100 turns Kamailio allows), or waits 25 ms when the queue is empty. What arrives in the gap, and while a run is busy with a send, waits in the queue (512 copies); a burst that fills it is dropped and counted (`queue`) and nothing else is lost: for every feed `offered` (a counter read with `kamcmd htable.dump stats`, `cap_<feed>_offered`) equals sent plus errors plus the drops. The rate is that of the sending module: **about 3600 copies a second per feed** over UDP to a receiver on the same host (a load of 4500 calls at 1500 a second on a development laptop in a container: 12201 offered, 10620 sent, 1581 dropped in the queue, none unaccounted for; a load of 1200 calls at 300 a second, about 1650 copies a second, was sent whole). A TCP or TLS feed to a remote receiver will be slower, and `max_pps` above what the sender can send only moves the drops from `rate` to `queue`. The default (1000) is a bound, not a promise: measure your own hardware with `cap_<feed>_sent`.

## The secret

`auth_key_file` holds a password. The SBC reads it when the files are installed (`osbc-apply`) and writes it only into `capture-secret.cfg` (mode 0640, group
`kamailio`). It is not in `kamailio.cfg`, in logs, in the API output, the export, or in an error message. The path is limited to letters, digits, `.`, `_` and `-`.

**The file must be placed on every node** (a pair's standby too): it is not replicated, because it is a secret. A host that lacks it (or whose file is not a password of the allowed characters) still takes the configuration: that feed is rendered switched off, nothing is copied to it, it counts as down (`capture.feed_unreachable`), and `osbc-apply` says on its log which file could not be read. Place the file and apply again to switch it on.

## What a copy carries

- **RTCP is not headers-only and has no TLS.** RTPEngine sends its RTCP statistics as JSON that includes the SDES items the endpoints put in the packets (CNAME, NAME, EMAIL, PHONE, LOC, as the endpoint wrote them), with the media addresses and the Call-ID. An `rtcp` feed is plain TCP or UDP only (`insecure_plaintext`): send it to a receiver on a network you trust, and name its `interface`.
- **A headers-only SIP copy is not free of personal data:** it still carries From, P-Asserted-Identity, Call-Info and a Geolocation URI (a reference, not the location itself).
- **What the copy of a forwarded message shows.** The copy of a message the SBC sends is taken in `onsend_route`, where the script reads the message it received (`$mb`), not the buffer that goes out (`$snd(buf)`). A copy of an outgoing request therefore shows the headers as they came in (the address and Via of the inbound leg), not as the SBC rewrote them for the trunk; a body of an outgoing message is the inbound one. The body of the outgoing buffer cannot be told from its headers by a safe cut in this build (no search transformation exists), so the copy is not taken from it. A reply the SBC forwards is copied as it is sent (`onsend_route_reply`; before that was set, a feed had only the replies the SBC received). Replies the SBC makes itself (`sl_send_reply`) are not copied.

## Network

A feed's traffic leaves by the link named by `interface` (the firewall's `output` chain drops the receiver's address on any other link). See [NETWORK.md](NETWORK.md#capture-feed).

## Another sink beside the NENA i3 logging service

[I3-LOGGING.md](I3-LOGGING.md): `osbc-i3log` also receives copies of SIP, those of emergency calls only. A capture feed and that service do not share state (the i3 copies are sent
at once over loopback, with no queue); `siptrace` is loaded and set once for both. With i3 logging a feed must use HEP 3 and may not use port 8097, the service's; a feed's password also goes, over loopback, with the copies for
that service. Capture
feeds are for troubleshooting; the i3 service is the record.

## Tests

Unit and render tests run with `go test ./...`. The integration tests (`go test -tags integration ./internal/render -run Capture`) run the real SBC image against a HEP v3
receiver written for the test (`test/heprecv`): they decode the chunks (capture id, protocol, timestamps, payload type, payload, correlation id), and prove that a PIDF-LO
and an SDP do not reach a feed by default and do with `include_bodies`; and that a dead feed does not slow a call. `TestRTCPOfACallReachesTheFeed` sends RTP and RTCP sender reports through the media relay of a call and checks that the receiver gets RTCP chunks (HEP payload type 5, RTCP JSON as RTPEngine emits it) whose correlation id is the call's Call-ID.

### The lab feed (on by default in the integration suite)

**Every SBC container the integration suite starts is also given a second capture feed to the lab receiver (`172.0.0.93:9060` (the lab's address: 172.0.0.0/16 is the lab's own network but publicly routable address space, which is why the probe must succeed before anything is sent), TCP, HEP v3, `include_bodies` false, SIP
and RTCP, a rate cap of 20 a second).** The runs therefore send synthetic traffic to the lab receiver unless you turn it off with `OSBC_IT_CAPTURE=off`. The agent id of a run is a number that grows
from run to run (the seconds since 2020), so its traces can be found. Before a run the harness tries a TCP connect (3 s) from a container of the SBC image, which is the path the SBC's own copies take (the host's may differ): if it fails, the feed is left out, with one log line,
and the test does not fail.

- `OSBC_IT_CAPTURE=off` leaves it out. `OSBC_IT_CAPTURE=host:port` sends it there instead (after the same probe).
- The lab receiver offers no TLS and `include_bodies` needs TLS, so the lab feed is **headers only**, over plain TCP (`insecure_plaintext`).
- The load and flood tests do not have it.
- The feed and the receiver's data are **deliberately left in place** after a run: no test or helper removes or reverts them.

## Limits to know

- The TLS check is of the certificate chain against the CA of the context: any certificate that CA signed is accepted, whatever its name. Give the feed a `tls_context`
  whose CA signs only the capture receivers, not one shared with trunks or PSAPs.
- A host name is resolved by the SBC (only for a SIP feed: an `rtcp` feed is an IP address); a name that resolves to a loopback or link-local address is not refused. Prefer an IP address, and always one with `include_bodies`.
- A headers-only copy is not free of personal data: it still carries From, P-Asserted-Identity, Call-Info and a Geolocation URI (a reference, not the location itself).
- The rate cap counts messages before the source checks of the SBC, so a flood from a refused source can use up `max_pps` and blind the feed for its duration.
