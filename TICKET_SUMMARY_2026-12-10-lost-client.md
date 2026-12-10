# Ticket summary: LoST client library (LoST routing, slice 2)

## Description
Location based routing of emergency calls needs a LoST (RFC 5222, NENA-STA-010) client. This change adds it as a self-contained package, `internal/lost`: no SIP stack, no Kamailio, no configuration wiring, no new third-party dependency. Nothing calls it yet.

## Acceptance Criteria
- The location is taken from a request: the PIDF-LO part named by `Geolocation: cid:`, else any PIDF-LO part, else a `geo:` URI. Geodetic (RFC 5491 shapes) and civic. References are returned, never fetched. DOCTYPE is refused; size, depth and element counts are capped.
- `findService` is sent with the geodetic-2d or civic profile, the service URN, `recursive="true"`, boundaries by reference and the call and incident identifiers.
- Responses are parsed strictly and bounded; errors and redirects are failures.
- HTTPS with CA verification and optional client certificate; plaintext only when enabled; no redirects; 800 ms per server and 1.5 s in total; failover; circuit breaker; in-flight cap; the resolved address is checked at dial time.
- Answers are cached per service and exact location, honouring `expires`, `NO-CACHE` and a capped `NO-EXPIRATION`, with bounded entries and bounded stale use.
- The result is a configured trunk name or a typed reason, never a URI. The location is never logged.

## Work Implemented
- `internal/lost`: `Extract`, `ParsePIDFLO`, `NormalizeURI`, `New`, `Router.Route`, `Router.Close`, `Router.Unavailable`, `Decision`, `Reason`.
- Choices made where the design was silent:
  - Three dimensional shapes are sent as their two dimensional footprint (the geodetic-2d profile).
  - Of several locations in one document: device, then tuple, then person; the first chunk (RFC 5491 rules 7 and 8).
  - Only `Geolocation-Routing: no` stops routing; an absent header does not.
  - `notFound`, `locationInvalid`, `SRSInvalid`, `serviceNotImplemented`, `locationProfileUnrecognized` and `badRequest` are final: no other server is asked and the stale entry is dropped. Other errors, redirects and transport failures go to the next server and may use a stale entry.
  - The first `<mapping>` and the first configured `<uri>` in it decide.
  - URI matching: scheme, host and parameter case and parameter order are ignored; a written port differs from none; URIs with headers never match; two trunks with one URI are refused.
  - A server is charged a timeout only when it had its whole per-server time; negative values other than the stale bound are refused.
  - Defaults: breaker after 3 failures, probe (`listServices`, no location) every 2 s, 256 queries in flight, 10000 cache entries, 1 h fresh at most, 1 h stale at most, 64 KiB per document.

## Testing Needed
- `make lint`, `go vet ./...`, `go test -race ./internal/lost/...`
- `go test -run '^$' -fuzz FuzzParsePIDFLO -fuzztime 30s ./internal/lost` (also `FuzzExtract`, `FuzzParseResponse`)
- Manual check done: three queries (point, circle, civic) against the tftsr-callgen LoST simulator returned the expected PSAP URIs.
- With the sidecar (slice 3): TLS and client certificate against a real ECRF.
- Left for the configuration slice: refuse a server whose IP literal can never be dialled (today refused at dial time, so every call goes to the default trunk).
