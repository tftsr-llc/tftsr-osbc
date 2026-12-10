# Ticket summary: LoST client library (LoST routing, slice 2)

## Description
Location based routing of emergency calls needs a LoST (RFC 5222, NENA-STA-010) client. This change adds it as a self-contained package, `internal/lost`: no SIP stack, no Kamailio, no configuration wiring, no new third-party dependency. Nothing calls it yet.

## Acceptance Criteria
- The location is taken from a request: the PIDF-LO part named by `Geolocation: cid:`, else any PIDF-LO part, else a `geo:` URI. Geodetic (RFC 5491 shapes) and civic. References are returned, never fetched. DOCTYPE is refused; size, depth and element counts are capped. A geodetic shape needs an `srsName` (`urn:ogc:def:crs:EPSG::4326`/`4979` or the `opengis.net/def/crs/` form), and `srsDimension` and the number of values must agree with it.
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
  - Identical queries (service and exact location) share one request, which has its own total budget; each caller keeps its own deadline. The server sees the identifiers of the first call only.
  - 6to4 and Teredo addresses are refused when an embedded IPv4 address is; IP literals that can never be dialled are refused at startup.
  - Defaults: after 3 failures a probe (`listServices`, no location), the breaker opens only if it fails, then every 2 s, 6000 queries in flight, 10000 cache entries, 1 h fresh at most, 1 h stale at most, 64 KiB per document.

## Testing Needed
- `make lint`, `go vet ./...`, `go test -race ./internal/lost/...`
- `go test -run '^$' -fuzz FuzzParsePIDFLO -fuzztime 30s ./internal/lost` (also `FuzzExtract`, `FuzzParseResponse`)
- Manual check done: three queries (point, circle, civic) against the tftsr-callgen LoST simulator returned the expected PSAP URIs.
- With the sidecar (slice 3): TLS and client certificate against a real ECRF.
- Slice 3: `RLIMIT_NOFILE` (the unit's `LimitNOFILE`) must be at least about 6001 x servers plus the SIP sockets.
- Known limit: calls that join a query already under way send no query of their own, so the server sees only the first caller's call and incident identifiers.
