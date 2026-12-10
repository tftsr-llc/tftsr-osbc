# LoST routing (paid features `nena` and `lost`)

**Status: not usable for routing yet.** What exists: the configuration with its validation and license gate, the LoST library, and the `osbc-lost` sidecar.
A configuration with a `lost` section is still refused when it is offered as a candidate or imported, and at render time ("not implemented yet"), the
signalling service does not call the sidecar, and nothing installs its configuration. No call is routed by location. The fields are described in
[CONFIG.md](CONFIG.md).

LoST routing chooses the trunk of an emergency call by the caller's location: the SBC asks a LoST server (an ECRF, RFC 5222) which service URI covers the
location, and sends the call to the trunk that carries that URI.

## Engine

A Go sidecar, `osbc-lost`, listens on localhost as its own service. Kamailio calls it with `http_async_client`. It reads the location, queries, caches, and
replies with nothing but the name of a configured trunk.

## The sidecar

`osbc-lost` is in the image (unit `osbc-lost.service`, user `osbc-lost`, enabled). Its unit starts it only when `/etc/osbc-lost/osbc.json` exists, and nothing
creates that file in this build. Installed by hand it serves requests from this host only; calls are not affected.

- Configuration: `/etc/osbc-lost/osbc.json`, an OSBC configuration document, validated as the renderer validates it. Without a `lost` section the sidecar exits
  with status 0.
- TLS: the files of the `tls_context` are read from `/etc/osbc-lost` under the same file names as in `/etc/osbc/tls` (root's, group `osbc-lost`, mode 0640).
  The sidecar is not in the group `kamailio`, which can read every private key of the SBC.
- Routing listens on `127.0.0.1:8095`, health and counters on `127.0.0.1:8096`. Both take a loopback IP address only (`-listen`, `-status-listen`).
- Only the user `kamailio` can connect to 8095: the unit loads the table `inet osbc_lost` (`/usr/share/osbc/osbc-lost-guard.nft`) before it starts, and does
  not start without it. It is not part of the interface firewall (`osbc-firewall`), which is absent without `interfaces` and off with `osbc.firewall=off`.
  `nft flush ruleset` removes it until `systemctl reload osbc-lost`. A restart or reload of `nftables.service` loads it again; because the unit is
  `PartOf` that service, `systemctl stop nftables` also stops `osbc-lost`. The rule names port 8095: another `-listen` port is not guarded.
- While the sidecar is not running, another local user could bind 8095 and answer in its place: the rule limits who connects, not who listens. Nothing
  calls the port in this build; the slice that does must close this first (for example a systemd socket unit that holds the port).
- Port 8096 is open to every local user (one who binds it first costs health and counters, not routing), with at most 16 connections of its own, so it takes nothing from routing.
- `osbc-lost check` loads the configuration and TLS files. `osbc-lost dropin` prints the unit drop-in that adds the LoST servers' addresses (and, for a server
  written as a name, the name servers of `/etc/resolv.conf`) to `IPAddressAllow`; save it as `/etc/systemd/system/osbc-lost.service.d/10-servers.conf`, then
  `systemctl daemon-reload` and restart. The drop-in fixes the server addresses. Addresses of a name are those at that moment: when its DNS answer changes, make the drop-in again, or write the servers as IP addresses. Without the drop-in no server can be reached.

### Request

`POST /v1/route`. The body is the SIP request's body, unchanged (at most 128 KiB). Header fields (all optional, each at most once except
`Lost-Geolocation`; at most 16 KiB together):

| Header | Value |
|---|---|
| `Content-Type` | the SIP message's `Content-Type` |
| `Lost-Service` | the Request-URI's service URN; absent for a dialled emergency number (then `lost.service`, else `urn:service:sos`) |
| `Lost-Geolocation` | one SIP `Geolocation` value |
| `Lost-Geolocation-Routing` | the SIP `Geolocation-Routing` value |
| `Lost-Content-Id` | the SIP message's `Content-ID` |
| `Lost-Call-Id`, `Lost-Incident-Id` | the emergency call and incident identifiers (NENA-STA-010), sent to the LoST server |
| `Lost-Sip-Call-Id` | the SIP `Call-ID`, for the log line only |

### Reply

`text/plain`, exactly `trunk=NAME` or `reason=WORD`; every `reason` means the default trunk.

| Status | Reply |
|---|---|
| 200 | `trunk=NAME`, or `reason=` `no-location`, `bad-location`, `by-reference`, `routing-not-allowed`, `bad-service`, `timeout`, `unreachable`, `server-error`, `redirect`, `bad-response`, `rejected`, `unmapped-uri`, `overload` |
| 400 / 413 / 500 / 503 | `reason=bad-request` / `too-large` / `internal` / `overload` (more than `-max-requests`, 1024) |

At most twice `-max-requests` connections are open. Read timeouts: 1 s for the header, 2 s for the request; an idle connection is closed after 2 s.

### Health, counters and log

On port 8096: `GET /healthz` answers `ok` while the process serves (a LoST server being down does not change it). `GET /metrics` is Prometheus text:
`osbc_lost_requests_total{outcome}`, the histogram `osbc_lost_request_duration_seconds` and the gauge `osbc_lost_servers_unavailable`. Nothing scrapes it
yet. One log line per routed request: Call-ID, outcome, trunk, milliseconds; at most 200 at once and then 100 a second (the rest are counted in
`osbc_lost_log_lines_suppressed_total` and reported in the log). No location, location URI or service URN is logged or counted.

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
2. The LoST library (done).
3. The sidecar, its unit and TLS (done).
4. Accept service URN calls and send them to `default_trunk`.
5. Packaging, suspend and resume of the request in Kamailio, installing the sidecar's configuration, TLS files and drop-in, integration tests.
6. Overflow, alarms, metrics.
7. Location by reference (HELD and SUBSCRIBE; design pending).
8. Lab and load runs, operator documentation.

The call generator's LoST server simulator is the test target; it does not simulate a location server yet.
