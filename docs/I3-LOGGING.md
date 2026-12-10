# NENA i3 logging (paid features `nena` and `lost`)

**Status: configuration only.** The `i3_logging` section is validated, exported, imported and part of the shared configuration of a pair
([CONFIG.md](CONFIG.md#i3_logging-nena-i3-logging-a-paid-feature-not-active-yet)). Nothing sends an event: a configuration that has the section is refused when it
is offered as a candidate, imported or rendered ("not implemented yet", 501). Without the `nena` and `lost` features the refusal is "not licensed". The rest of
this page is the design the later slices follow.

## What is logged

A Logging Service (NENA-STA-010, i3 section 4.12) receives LogEvents. Every event has `logEventType`, `timestamp` (RFC 3339 with offset), `elementId` and
`agencyId`, and when they apply `callId`, `incidentId`, `callIdSIP` and `ipAddressPort`. Events: `CallStart`, `CallEnd`, `CallSignalingMessage` (every received
SIP message, and every changed or originated outgoing one, SUBSCRIBE and NOTIFY included), `LostQuery`, `LostResponse`, `LocationQuery`, `LocationResponse`,
`Route` (recipient URI and cause), `Versions`, `MediaStart` and `MediaEnd`. A location fetched by reference is logged as LogEvents; ordinary logs never carry a
location.

## Identifiers

A missing `emergency-CallId` or `emergency-IncidentId` Call-Info header is added (`urn:emergency:uid:callid|incidentid:<10 to 32 characters>:<element FQDN>`,
made in Kamailio); a valid one that arrives is kept. LoST queries carry the `emergencyCallIncidentId` extension, which is left out of the cache key.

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
- Cross-rule: a `lost` section that fetches locations by reference needs `i3_logging`. Nothing configures the fetch yet; the check is in place
  (`lostDereferences` in `internal/config/i3log.go`) and is switched on by the slice that adds it.

## Order of work

1. Configuration and gates (this slice).
2. Event and JWS library. 3. Spool and sender. 4. Identifiers and the LoST extension. 5. SIP capture and call events. 6. LoST, location and route events.
7. Alarms and docs.

Open points: the exact bodies and base path of the Appendix E OpenAPI, the empty signature for `none`, how siptrace is packaged, the Ed448 library (likely
`cloudflare/circl`, BSD-3).
