# NENA i3 logging (paid features `nena` and `lost`)

**Status: the library exists (`internal/i3log`); nothing uses it yet.** There is no `i3_logging` configuration, no `osbc-i3log` service and no spool.
This page is the design and what the library does today. The slices are listed in [Order of work](#order-of-work).

The SBC sends NENA i3 LogEvents (NENA-STA-010.3f, 4.12.3.1 and 5.10) to at least two Logging Services. Events carry data meant for the Logging Service
only: location and SIP messages never reach an ordinary log.

## Design (decisions of 2026-12-10)

- A service `osbc-i3log` with its own user. `osbc-lost` hands it events without blocking; Kamailio mirrors SIP over loopback (siptrace).
- Events: CallStart, CallEnd, CallSignalingMessage, LostQuery, LostResponse, LocationQuery, LocationResponse, Route, MediaStart, MediaEnd (and Versions
  later). Missing `emergency-CallId` and `emergency-IncidentId` Call-Info headers are added; LoST queries carry the `emergencyCallIncidentId` extension
  (kept out of the cache key).
- Delivery: a bounded memory queue, then an on-disk spool (default 2 GB, age cap, free-space floor), one cursor per destination. Calls never wait.
  When the spool overflows, SIP-message events are dropped before location and LoST events, counted, and a critical alarm is raised.
- Signed (Ed448) when a key exists and the service accepts it, else unsigned. Dereferencing a location by reference without a Logging Service is refused.
- The spool is mode 0700, left out of the journal, support bundles and backups, deleted once every destination has acknowledged, and node-local in an HA pair.
  There is no local retrieval API.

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

## Testing

Unit tests, fuzz tests (`FuzzBuilders`, `FuzzParseVersions`, `FuzzParseLogEventID`), and round trips against a fake Logging Service in `httptest`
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

- Appendix E (the OpenAPI document) was not read: the base path, the exact JSON of LostQuery's `queryAdapter` and `responseAdapter` (sent here as a JSON
  string holding the XML), and whether `mediaLabel` is one string per event (here it is) are readings of the prose.
- The 434 rule: the design said "recorded, no retry". The library re-reads Versions and signs again once, as for 438, then keeps the event.
- Which conditional fields a type needs follows the call generator's simulator; the standard states them as "if associated with a call, an incident, a
  SIP call, or when the other element is known".

## Order of work

1. Config and gates. 2. **Event and JWS library and client (this page).** 3. Spool and sender. 4. Identifiers and the LoST extension. 5. SIP capture and
call events. 6. LoST, location and route events. 7. Alarms and the rest of the docs.
