# LoST routing (paid features `nena` and `lost`)

**Status: design. Only the configuration, its validation and the license gate exist.** A configuration with a `lost` section is refused when it is offered as a
candidate or imported, and at render time ("not implemented yet"), so nothing is routed by location. The fields are described in [CONFIG.md](CONFIG.md).

LoST routing chooses the trunk of an emergency call by the caller's location: the SBC asks a LoST server (an ECRF, RFC 5222) which service URI covers the
location, and sends the call to the trunk that carries that URI.

## Engine

A Go sidecar, `osbc-lost`, listens on localhost as its own service. Kamailio calls it with `http_async_client`. It reads the location, queries, caches, and
replies with nothing but the name of a configured trunk.

## When a call is routed by location

All of these: the `emergency` section is present, the license has `nena` and `lost`, the source is eligible, and the Request-URI is `urn:service:sos` (or a
sub-service) or a configured emergency number. `Priority` or `Resource-Priority` alone is not enough: a callback must not be rerouted. `test.sos` is queried,
without the emergency exemptions.

## Location

In this order: the PIDF-LO part named by `Geolocation: cid:`, else any PIDF-LO part, else a `geo:` URI. Location by reference (HTTPS HELD, SIP or PRES
SUBSCRIBE) is dereferenced, only to allow-listed location servers. A DOCTYPE is refused, and size and depth are bounded. Location is never logged.

## Query and mapping

`findService`, geodetic-2d or civic, with the call's service URN (or the configured `service`), `recursive="true"`, boundary by reference.

The returned `<uri>` is matched, normalised and exact, against each trunk's `lost_uris`. This is not RFC 3261 URI equivalence: a URI with one parameter
more is another URI. No DNS lookup is done, and no LoST or HTTP redirect is followed. The
Kamailio script checks the name again and uses the trunk's normal setup (call admission, TLS gate, media).

## Failure

A fresh answer; else an unexpired cached one; else a bounded stale entry; else `default_trunk` (timeout, error, unmapped URI, no location, overload, sidecar
down). LoST never rejects a call. A chosen trunk that is full, or answers 408 or 503, overflows to `default_trunk`.

## Limits

- Timeouts: 800 ms per server (`timeout_ms`), 1.5 s in total, 2 s in Kamailio. A circuit breaker with background probes, and a cap on queries in flight.
- Cache: keyed by service URN and exact location; `expires` and `NO-CACHE` are honoured, `NO-EXPIRATION` is capped (`max_cache_seconds`); bounded in size.
- TLS: HTTPS with CA verification, optional mutual TLS; HTTP only with `insecure_http`. The unit may reach only localhost, the ECRFs and the location servers.
  Validation refuses server addresses that are written as this host, link-local or a metadata service; the sidecar must also check the address it connects to,
  since a host name can resolve to one.

## Request-URI sent to the trunk

Per trunk, `emergency_request_uri`: `keep` (default) leaves the service URN and adds a `Route` to the trunk; `rewrite` sends `sip:911@trunk`.

## License

Without `nena` and `lost`, a configuration with a `lost` section is not rendered and the running configuration is kept, as for the emergency class.

## Observability

Counters of outcomes and latency; alarms `lost.unreachable`, `lost.default_routing` and `lost.unmapped_uri`; one log line per call with the Call-ID, the
outcome and the trunk.

## Order of work

1. Configuration, validation, license gate (done).
2. The LoST library.
3. The sidecar, its unit and TLS.
4. Accept service URN calls and send them to `default_trunk`.
5. Packaging, suspend and resume of the request in Kamailio, integration tests.
6. Overflow, alarms, metrics.
7. Location by reference (HELD and SUBSCRIBE; design pending).
8. Lab and load runs, operator documentation.

The call generator's LoST server simulator is the test target; it does not simulate a location server yet.
