# NENA i3 logging (paid features `nena` and `lost`)

**Status:** events are recorded and sent for emergency and test calls: CallStart, CallEnd, CallSignalingMessage, Route, LostQuery and LostResponse, with
alarms ([ALARMS.md](ALARMS.md#i3-logging)). **Not emitted yet:** LocationQuery and LocationResponse, MediaStart, MediaEnd and Versions events. The fetch of a
location by reference is built ([LOST.md](LOST.md#location-by-reference)) and is not logged. The section ([CONFIG.md](CONFIG.md#i3_logging-nena-i3-logging-a-paid-feature)) is refused as "not licensed" without the `nena` and `lost` features.

## What is logged

A Logging Service (NENA-STA-010, i3 section 4.12) receives LogEvents. Every event has `logEventType`, `timestamp` (RFC 3339 with offset), `elementId` and
`agencyId`, and when they apply `callId`, `incidentId`, `callIdSIP` and `ipAddressPort`. Events of the design (see the status above for those sent today): `CallStart`, `CallEnd`, `CallSignalingMessage` (every received
SIP message, and every changed or originated outgoing one, SUBSCRIBE and NOTIFY included), `LostQuery`, `LostResponse`, `LocationQuery`, `LocationResponse`,
`Route` (recipient URI and cause), `Versions`, `MediaStart` and `MediaEnd`. A location fetched by reference is to be logged as LogEvents (not yet); ordinary logs never carry a
location.

## Identifiers

A missing `emergency-CallId` or `emergency-IncidentId` Call-Info header is added (`urn:emergency:uid:callid|incidentid:<10 to 32 characters>:<element FQDN>`,
made in Kamailio); a valid one that arrives is kept. LoST queries carry the `emergencyCallIncidentId` extension, which is left out of the cache key.

Done (slice 4), in `route[I3_IDS]` of the rendered script, for an emergency call (`$var(emerg) == 1`) and a test call (`urn:service:test.sos` or a sub-service of it, from a source that may mark emergency calls) before it is dispatched:

- Up to 8 `Call-Info` lines are read. An identifier is accepted when it is `<urn:emergency:uid:callid|incidentid:<10 to 32 letters or digits>:<host name>>` with
  `purpose=emergency-CallId` or `emergency-IncidentId` (in any case, in any position among the parameters, ending at `;`, `,` or the end) and the host name is not this
  element. The first of each kind that qualifies is kept as it came and used.
- A missing one is made: 24 hex characters of an MD5 over the lengths and values of the Call-ID and From-tag, the CSeq number, the source address and the kind, then `:` and
  `element_id` in lower case (as `i3log.MakeURN` writes it). A retransmission gets the same one. It is added as a `Call-Info` header of the forwarded INVITE.
- One that is malformed (wrong length, characters or host), names this element (a caller cannot pass off an identifier as ours) or stands after the 8th line is left in the message and **not
  used**: ours is made and added after it, so a forwarded INVITE can then carry two of that kind, theirs first. A rate-limited warning names the source address and Call-ID.
- The LoST query is told the identifiers settled on (`Lost-Call-Id`, `Lost-Incident-Id` to `osbc-lost`, which sends `emergencyCallIncidentId`), never a malformed one.
- The variables are cleared for every request, so a call never inherits another's.
- Only where LoST routing is configured: without it the SBC refuses a `test.sos` call (403) before this step.
- A test call is still not an emergency call to the SBC: no emergency limits, priority or relay label. Its identifiers have the same form as a real call's, so whatever reads them later has to tell the two apart by the service URN.
- Not done: the identifiers are not yet kept for the call's events (slice 5).

## The copy from the signalling service (`internal/i3log/capture`)

The signalling service mirrors each SIP message of an emergency call, and of a test call, to the logging service as a HEP 3 datagram over loopback, with
`i3|<in|out>|<emergency-CallId URN>|<emergency-IncidentId URN>|<SIP Call-ID>` in the correlation id. The Call-ID is the one Kamailio parsed: the decoder never
reads headers, so line endings or a second header written by a caller cannot change which call a record names. Bytes of it that are not visible ASCII become `?` and it is cut at 512. `capture.Decode` takes exactly one packet: a packet without the mark is
`ErrNotOurs`, anything short, wrong or without source, time, SIP protocol type, a Call-ID or a payload is `ErrMalformed`. The other element (`ipAddressPort`) is the source of an
incoming message and the destination of an outgoing one. Each byte that is not UTF-8, and NUL, becomes `?`, so the message never grows and is never too large for an event: the record is altered there rather than lost.

**The signalling side** (`internal/render/i3script.go`). When an emergency or test call is admitted (it has its dialog), its identifiers are kept under a digest of the Call-ID,
with its From tag and the addresses it uses (the caller's, and each one the call is sent to), and the INVITE is copied. From then a message with that Call-ID is copied when it
carries that tag and, if received, comes from one of those addresses or from one a trunk is configured to send from: what is received as it came (`$mb`), what is sent as it goes out (`$snd(buf)`, forwarded replies
included). Copies are whole, bodies and all, so they hold the caller's location; they stay on this host until `osbc-i3log` sends them on over TLS. The mark is built by the
script alone, from its own identifiers and `$ci`: the capture feeds use the caller's Call-ID as their correlation id, so no feed may use port 8097 (a caller could otherwise
write the whole mark). There is no queue (a
datagram to this host does not wait).

**CallStart and CallEnd.** The script marks them itself, with `start` when a call is admitted and `end` when its dialog ends or fails before an answer, when the SBC refuses it
without a transaction, or when the SBC itself makes a BYE for it (a mark, not a message: the service makes the event from it; one a call, whatever the number of BYEs). Both name the incoming direction and the caller's address. A call goes on over a restart of Kamailio and its end is sent; one that was cut while it was set up has no end.

**LostQuery and LostResponse.** `osbc-lost` makes them for every query it puts to a LoST server (the whole documents, the server's address, one
`queryId` for the pair) and sends each as one datagram to the same port. An answer that cannot be carried (none, not text, over 65507 bytes) is a
response with a status: the reason's name, or `too-large`. They are filed under the identifiers and the SIP Call-ID of the call that had the query
made. The service takes them only under its own `element_id` and `agency_id`. `osbc-lost` does not yet count an event it could not make or send.
The apply sets the logging service up before a sidecar that will record, and stops it after. A call answered from the cache, or one that waited for a query another call started, has none of its own. A query is made before admission,
so a call the SBC then refuses can have them.

**Route.** Each time an emergency or test call is sent to a trunk address for the first time, a `Route` event records the Request-URI as it was sent
(`recipientUri`; a call that keeps its service URN names that, and `ipAddressPort` says where it went) and why (`cause`): `lost` (the trunk the location
answer chose), `default` (routed by location, no answer to go by), `route` (not routed by location), `failover` (the address before failed), `overflow` (moved to the default trunk: the chosen one was full,
unusable or failed). Counters `i3_copied` and `i3_dropped`.

Limits:
- With a capture feed that has an `auth_key_file`, the sending module puts that password in these copies too (it has one setting for all it sends). They go over loopback to
  `osbc-i3log`, which ignores it; the port is held by its socket unit while the SBC has the section.
- A message over 65000 bytes, and more than 50 a second of one call each way (received ones counted by address), are counted and not copied.
- A message received from an address that is neither one the call has used nor one configured for a trunk is not copied (a hostname trunk with no `sources` that answers from
  an address it was not sent to).
- The BYEs the SBC makes itself (an operator ending a call) and the replies it makes without a transaction are not copied as messages.
- A call that is refused before it is admitted (over a limit, no route) has no copies.
- A call that has ended is filed for 120 s more; an entry that nothing ended expires with the call cap plus an hour. The entries are copied to the other node of a pair.

## The service (`osbc-i3log`, `internal/i3log/service`)

In the image (user `osbc-i3log`, units `osbc-i3log.service`, `.socket` and `-setup.service`). `osbc-i3log run` listens for the copies on `127.0.0.1:8097`. It takes the socket from a socket unit and refuses to start without one, so no other local user can take
the port while it is down (`-no-socket-unit` opens it itself, for a lab). It, hands each event to the spool in
`/var/lib/osbc-i3log/spool` without waiting, and runs one sender a server. It reads the installed configuration and the TLS and signing files from `/etc/osbc-i3log`,
writes `/run/osbc-i3log/status.json` (mode 0644: counts, spool size, each server's state, no content) every 5 seconds, does not run as root, and exits 2 on a mistake in
the configuration or its files. `osbc-i3log check` only validates.

**Installed by the apply.** A configuration with the section renders `/etc/osbc-i3log/osbc.json` and copies of the TLS context's files and of the signing key and
certificate (`i3-*.`, mode 0640, group `osbc-i3log`). The apply helper then starts `osbc-i3log-setup.service`, which runs `osbc-i3log check`, holds the port and restarts the
service; a configuration the service refuses fails the apply and the previous files come back. A change of only what the service reads drops no call. Without the section the
socket and service are stopped. Only the users `kamailio` and `osbc-lost` may send to the port (`osbc-i3log-guard.nft`). The unit's network is open except to loopback and link-local addresses.
A name server on the appliance itself (127.0.0.1 or 127.0.0.53) cannot be used by the service: name Logging Services by address then, or point the appliance at a remote name server.
The set-up fails, and with it the apply, when the service does not stay up for three seconds after it is started. A stopping service reads what is already queued on its
socket (half a second at most); copies that arrive later in a stop, or while it is down, are lost, as is what was queued when it crashed.
Known limit: when the service has failed and the distribution's `nftables` service is restarted, the guard of the port is not loaded again until the service or socket
starts, so a local user could queue forged copies meanwhile.

## Delivery

- `POST <base>/LogEvents` with a flat-serialization JWS (`protected`, `payload`, `signature`); `201` carries the `logEventId`. `GET <base>/Versions` returns
  `serviceInfo.requiredAlgorithms`. Algorithms: EdDSA (Ed448) or none. A client supports both; the signed header carries `x5c`, or `x5u` and `x5t#256`.
  Signed events are preferred when a key exists (`signing.mode`).
- HTTPS, TLS 1.2 or later, perfect forward secrecy, mutual authentication with certificates that trace to the PCA. At least two Logging Services (hence
  `single_server_ok`).
- A new service, `osbc-i3log`, with its own user. `osbc-lost` hands it events without blocking, and Kamailio's siptrace mirrors SIP over the loopback.
- A bounded memory queue, then an on-disk spool (`spool_max_mb`, `max_age_hours`, a free-space floor), batched fsync, one cursor per destination. Calls never wait.
- Retry every 1 to 60 s. 434 is recorded and not retried; 438 rereads `Versions` and signs again; 460 to 463 quarantine the event; 5xx, 454, timeouts and
  authentication failures keep it.
- Overflow drops SIP-message events before location and LoST events, counts them and raises a critical alarm. A status file is synced into the alarms by `osbc-api`.

## Privacy

The spool is mode 0700 and kept out of the journal, support bundles and backups. An event is deleted once every destination has acknowledged it. There is no local
retrieval API. A pair's spools are per node: they are not replicated.

## Rules of the configuration

- `element_id` is an FQDN of at least two labels, `agency_id` is bounded and limited to letters, digits, `.`, `-`, `_`.
- Servers: 1 to 4, HTTPS unless `insecure_http`; no credentials, query or fragment; no loopback, link-local or cloud metadata address; two required unless
  `single_server_ok`.
- The TLS context must verify the servers (`ca_file`) and present an identity (mutual TLS).
- Cross-rule, **not switched on**: a `lost` section that fetches locations by reference is meant to need `i3_logging`. The check is in place
  (`lostDereferences` in `internal/config/i3log.go`) but still answers no, although the fetch can be configured (`dereference_hosts`).

## The library

### Events (`event.go`)

One builder per event: `NewCallStart`, `NewCallEnd`, `NewCallSignalingMessage`, `NewLostQuery`, `NewLostResponse`, `NewLocationQuery`,
`NewLocationResponse`, `NewRoute`, `NewMediaStart`, `NewMediaEnd`. Each takes a `Common` (time, `elementId`, `agencyId`, `callId`, `incidentId`,
`callIdSIP`, `ipAddressPort`) and the fields of its type, and returns an immutable `*Event` or an error that names the field and never the value.

| Event | Required besides `logEventType`, `timestamp`, `elementId`, `agencyId` | Also |
|---|---|---|
| CallStart, CallEnd | callId, incidentId, callIdSIP, direction | standardPrimaryCallType (code) |
| CallSignalingMessage | callId, incidentId, callIdSIP, ipAddressPort, direction, text | |
| LostQuery | callId, incidentId, ipAddressPort, direction, queryId, queryAdapter | |
| LostResponse | callId, incidentId, ipAddressPort, direction, responseId, and responseAdapter or responseStatus | |
| LocationQuery | callId, incidentId, ipAddressPort, direction, queryId, uri, text | |
| LocationResponse | callId, incidentId, ipAddressPort, direction, and text or responseStatus | |
| Route | callId, incidentId, recipientUri | cause (a code, not text) |
| MediaStart | callId, incidentId, direction, mediaLabel | sdp |
| MediaEnd | callId, incidentId, mediaLabel | |

callIdSIP, ipAddressPort and the rest are accepted, when valid, on every type.

Rules the builders enforce: `timestamp` is RFC 3339 with a numeric offset of whole minutes and milliseconds (UTC is written `+00:00`); `elementId` and
`agencyId` are host names (not addresses); `callId` and `incidentId` are `urn:emergency:uid:callid|incidentid:<10-32 alphanumerics>:<FQDN>`; `callIdSIP`
is kept exactly as given (visible ASCII, at most 512 bytes, no change of case); `ipAddressPort` is an IP, `IP:port`, `[IPv6]:port`, or a name with an
optional port, written in normalized form (IPv4-mapped addresses unmapped, no zone, port 1 to 65535); ids, labels, status and cause are short codes
(`[A-Za-z0-9._:+-]`, at most 64 characters), so a street address or a document does not fit in them. Unknown members are refused.

Content (a SIP message, a LoST document, a location request or answer, an SDP) is a `Body`: UTF-8 without NUL, at most 128 KiB. An event is at most
256 KiB of JSON (`ErrTooLarge`). `EventFromPayload` reads a stored payload back and applies the same rules, so the spool can hold `Payload()` and
rebuild the event.

**Redaction.** `Event`, `Body`, `JWS` and `Signer` print a fixed text (type and size at most) under `String`, `GoString`, `Format` (every verb),
`LogValue`, `MarshalJSON` and `MarshalText`. `Event.Payload()` is the only way out, and is for the signer. The package logs nothing.

### Signing (`jws.go`, `signer.go`)

The JWS is flat serialization (`protected`, `payload`, `signature`; unpadded base64url). Unsigned: protected `{"alg":"none"}`, empty signature. Signed:
`alg` `EdDSA` (Ed448, RFC 8032 with an empty context), signature over `protected "." payload`, and either `x5c` (the chain, leaf first, standard base64,
at most ten certificates) or `x5u` with `x5t#256`; `x5t#256` is always written. `LoadSigner` reads a PKCS#8 PEM Ed448 key and a PEM chain, and
refuses a key that is not the first certificate's, an expired first certificate, a chain over ten, a file over 64 KiB, and an `x5u` that is not an
`https` URL without credentials or fragment. Go's `crypto/x509` parses an Ed448 certificate but cannot use its key, so the key is read from the
SubjectPublicKeyInfo. `Signer.NotAfter()` is for the later expiry alarm.

Algorithm negotiation: `ParseVersions` reads `versions[].serviceInfo.requiredAlgorithms`; of the versions that name `EdDSA` or `none` the highest
`major.minor` is in force; other algorithms are ignored. `Policy.Choose` takes `EdDSA` when there is a key and the service accepts it, else `none`
when it accepts that, else `ErrNoAlgorithm`.

### Client (`client.go`)

`NewClient(ClientConfig)` for one Logging Service; the sender builds one per `servers[]` entry.

- Requests: `POST <base>/LogEvents` (body: the JWS), `GET <base>/Versions`.
- `https` only; `http` needs `InsecureHTTP`. No credentials, query or fragment in the URL. TLS 1.2 or later, certificate verified against `RootCAs` (or
  the system's), optional client certificate (mutual TLS). No proxy, no redirects (a 3xx is `ErrRedirect`, never followed), no compression.
- The dial resolves the name once and connects to a checked address: loopback, unspecified, multicast, link-local (cloud metadata) and the other
  addresses `internal/lost` refuses are refused (`ErrAddress`), IPv4 inside NAT64, 6to4 and Teredo addresses included. The check is `lost.Dialable`.
- Per-request timeout (5 s, at most a minute) under the caller's context. At most 64 KiB of any answer is read.
- The policy from Versions is cached for ten minutes. If Versions cannot be read again, the last policy is used; with none, nothing is posted.

`Send(ctx, event)` makes at most two POSTs and returns a `Result`:

| Outcome | Disposition | Notes |
|---|---|---|
| 201 | `Delivered` | `LogEventID` when the answer has a usable one; a 201 with none is still delivered |
| 434 or 438 | read Versions again, sign again, POST once more (`Resigned`) | a second 434 or 438 is `Retry` |
| 460, 461, 462, 463 | `Quarantine` | the service refused the event; sending it again changes nothing |
| 454, 5xx, 408, 429, 401, 403, 407, any other status (200, 202 and 204 too) | `Retry` | `RetryAfter` from a delta-seconds `Retry-After`, at most an hour |
| timeout, no connection, TLS failure, redirect, bad address, unusable Versions, no acceptable algorithm | `Retry` | `Err` is `ErrTimeout`, `ErrUnreachable`, `ErrTLS`, `ErrRedirect`, `ErrAddress`, `ErrBadAnswer` or `ErrNoAlgorithm` |
| the caller's context ends | `Retry` | `Err` is the context's error |
| an event that cannot be encoded | `Quarantine` | |

`Result` and its errors hold no event content and no text from the server.

## The spool and sender (`internal/i3log/spool`)

Not wired into Kamailio, rendering or configuration yet: a library the later slices call.

**Intake.** `Spool.Submit(*Event)` puts the event in a bounded memory queue and returns. There are two: one for SIP-message and media events and one for all
others (4096 each), the writer drains the second first, and a byte budget (32 MiB, half of it for SIP and media) bounds both, so a flood of SIP messages
cannot push a call, location, LoST or route event out. When a queue or the budget is full it waits at most 2 ms, then drops the event,
counts it (reason `intake_full`) and returns false. `Close` closes the door before the writer's last drain, so no accepted event is left behind. A stuck disk, a slow fsync or a dead Logging Service never holds a call: the writer goroutine is the
only one that touches the disk, and the sender goroutines never touch the intake.

**Queues.** One per Logging Service (directory `srv-<digest of the URL>`), so an event is written once for each server and each has its own cursor.
A queue is append-only segment files (`<16 digits>.seg`, up to `spool_max_mb / 16` and 1 MiB each) and a `cursor`. A record is
`length | CRC-32C | type | enqueue time | JSON`; one fsync per batch of events. The cursor (segment, offset) is written to a temporary file, fsynced and
renamed, after 64 deliveries or a second, when a segment is used up and at shutdown.

**Crash recovery.** At start every segment is read. The valid records are kept; at the first record that is torn (a crash mid-write) or fails its CRC the
file is truncated there and one drop is counted (`corrupt`). Records before it are never rewritten. A cursor that is missing, damaged or not on a record
boundary means the queue is read from its first segment (at-least-once: more is sent, never less). A crash can repeat the deliveries made since the
cursor was last saved (at most 64 events or a second).

**Idempotence.** The Logging Service assigns `logEventId` in its 201 answer, so the client has no id to repeat. A repeat is the same JSON (timestamp,
`callIdSIP` and content), at most once more per crash. A Logging Service that wants to remove repeats can key on that.

**Files.** The spool directory is 0700 and its files 0600, made with `O_CREATE|O_EXCL|O_NOFOLLOW`; everything is opened with `O_NOFOLLOW` (and
`O_NONBLOCK`, so a pipe does not hold the start), `fstat` is checked after opening (regular file, owner is the service's user, no group or other access),
and a spool directory that is a link, owned by someone else or not 0700 refuses to open (`ErrInsecure`). The private signing key is opened the same way
(owner is the service's user or root, no group write, no other access; a symbolic link is followed and the file it reaches is checked).

**Size.** The cap is `min(spool_max_mb, bytes held + free space - reserve)`, the reserve being 128 MiB, shared evenly by the queues and recomputed every
two seconds. Quarantined events count against the cap and are removed after `max_age_hours`; so are the files of a `srv-*` folder that matches no configured server
(`Stats.Orphans` lists them until they are gone). A rewrite under a queue's lock is at most 16 segments of 1 MiB. Events past `max_age_hours` are dropped (`expired`) at the head of a queue and, for whole segments, every 30 s and before shedding.

**Overflow.** Priority, lowest first: `CallSignalingMessage`, then `MediaStart`/`MediaEnd`, then everything else (call, LoST, location, route). When a queue is
over its budget a new SIP-message event is dropped; a media event removes SIP-message records from the segments behind the head; any other event removes
SIP-message records, then media records, and only when nothing else is left the oldest segment behind the head (whole), and if that is not enough the new
event is dropped. Every drop is counted by reason (`overflow`, `expired`, `intake_full`, `corrupt`, `write_error`) and type. `Stats()` gives `Overflow`
(any overflow, intake or write drop: a warning alarm) and `LostCritical` (a non-SIP, non-media event dropped for that: a critical alarm), the counters,
the budget and what is used, and each queue's depth, bytes and oldest age.

**Sender.** `NewSender(spool, targets, opts).Run(ctx)`: one goroutine per Logging Service, events in order for each. A target is anything with
`Send(ctx, *Event) i3log.Result` (`*i3log.Client`). Delivered: acknowledge. `Retry`: keep, wait `max(Retry-After, jittered backoff)` (1 s doubling to 60 s,
half to full of the step), try the same event again, so order is kept. `Quarantine` (460 to 463, an unencodable event, a record that does not read
back as an event): the payload goes to `quarantine/<queue>/` (0600, newest 1000 files and 16 MiB kept, the oldest evicted and counted), the queue moves
on. If it cannot be kept it is dropped and counted (`QuarantineLost`). 434 and 438 are handled in the client. When `ctx` ends, a send in progress is
cancelled and its event stays spooled; the cursors are saved. One server being down never delays another.
`Health()` gives for each server: `Up` (false after a failed attempt, true again on an answer), `LastSuccess`, `LastError` (a fixed text, no content),
`ConsecutiveFailures`, `QueueDepth`, `QueueBytes`, `OldestAge`, and the counters delivered, retries, quarantined, evicted and lost.

**Identifiers.** `i3log.MakeURN(kind, id, element)` writes the element FQDN of a call or incident URN in lower case, so the same identifier is made on
every node whatever case the configuration used.

## Testing

Unit tests, fuzz tests (`FuzzBuilders`, `FuzzParseVersions`, `FuzzParseLogEventID`, and `FuzzDecodeRecord` for the spool), crash-recovery tests of the spool
(a segment truncated at many points inside its last record, a damaged middle), and round trips against a fake Logging Service in `httptest`
that follows the call generator's simulator (strict flat JWS, `requiredAlgorithms`, Ed448 verification against `x5c`, `x5t#256`, conditional fields by type,
201, 434, 438, 460, 461). A test against the real simulator runs when `OSBC_I3LOG_LAB_URL` is set:

    OSBC_I3LOG_LAB_URL=http://172.0.0.92:3100/Logging/v1 go test -count=1 -run TestLabSimulator -v ./internal/i3log

## Dependency

Ed448 is not in Go's standard library. The package uses `github.com/cloudflare/circl` v1.6.5 (`sign/ed448`, BSD-3-Clause), which needs
`golang.org/x/crypto` v0.54.0 (`cryptobyte`, BSD-3-Clause); `golang.org/x/sys` v0.47.0 is in `go.mod` only because circl requires it. Both licenses
are permissive and compatible with AGPL-3.0; the texts ship in `packaging/licenses/` and are listed in `THIRD_PARTY_LICENSES.md`, which a hygiene test
compares with `go.mod`. The Containerfile builds with `-mod=readonly` and copies `go.mod` and `go.sum*`, so `go.sum` must stay committed. A build
without network access needs the module cache or a vendor directory (`go mod vendor` and `-mod=vendor`); none is in the repository.

## Not decided or not verified

- `LostResponse.responseId` is the `queryId` of its query. The status of a response that carries none is this SBC's reason name, not a value looked up
  in the Status Codes Registry.
- Appendix E (the OpenAPI document) was not read: the base path, the exact JSON of LostQuery's `queryAdapter` and `responseAdapter` (sent here as a JSON
  string holding the XML), and whether `mediaLabel` is one string per event (here it is) are readings of the prose.
- The 434 rule: the design said "recorded, no retry". The library re-reads Versions and signs again once, as for 438, then keeps the event.
- Which conditional fields a type needs follows the call generator's simulator; the standard states them as "if associated with a call, an incident, a
  SIP call, or when the other element is known".

- The spool is per node and never replicated; the sizes of `spool_max_mb` and `max_age_hours` are per node, not per server (shared by the queues).
- O_NOFOLLOW applies to the spool only; key and certificate symlinks (Kubernetes secret mounts) are followed and the target is checked.
- REQUIREMENT for the wiring slice: every parent directory of the spool path must be owned by root or the service user and not group- or
  world-writable (the spool checks only the last component, so a writable parent could swap it between the check and the use).
- Security review notes not done in this slice: only the last path component is checked for links (a writable parent could race: the spool's parent must be root's or the service's); the queue
  folder name hashes the URL as written. After a failed write or fsync a queue goes on in a new segment and never trusts the old one; a read error that is not damage
  (descriptors, I/O) is retried and drops nothing.
- No metrics are exported yet; the status file holds the counts.

## Order of work

1. Configuration and gates.
2. Event and JWS library. 3. Spool and sender. 4. Identifiers and the LoST extension (done). 5. SIP capture and call events. 6. LoST, location and route events (LoST and route events done; location events are not, although the fetch by reference is built).
7. Alarms and docs (alarms done; metrics not yet).

The capture feed ([CAPTURE.md](CAPTURE.md)) is a separate, earlier user of siptrace: it has its own queue and sender process per feed, so the i3 mirror is a further sink beside it, not a replacement.

Open points: the exact bodies and base path of the Appendix E OpenAPI, the empty signature for `none`, how siptrace is packaged, the Ed448 library (likely
`cloudflare/circl`, BSD-3).
