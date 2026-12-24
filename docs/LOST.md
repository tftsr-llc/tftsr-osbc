# LoST routing (paid features `nena` and `lost`)

**Status: routing is active.** A configuration with a `lost` section routes eligible emergency calls by location. Overflow from a chosen trunk to
`default_trunk`, the `lost.*` alarms and the metrics are built. Not built yet: location by reference over SIP SUBSCRIBE, and lab and load runs (see [Order of work](#order-of-work)).
The fields are described in [CONFIG.md](CONFIG.md).

LoST routing chooses the trunk of an emergency call by the caller's location: the SBC asks a LoST server (an ECRF, RFC 5222) which service URI covers the
location, and sends the call to the trunk that carries that URI.

## Engine

A Go sidecar, `osbc-lost`, listens on localhost as its own service. It reads the location, queries, caches, and replies with nothing but the name of a
configured trunk.

Kamailio asks it from a group of processes of its own:

1. Before any processing (`event_route[core:pre-routing]`), an initial INVITE that is routed by location is answered `100 Trying` and handed to the `lost`
   workers (`sworker`). No process that receives SIP ever waits for the sidecar, so a slow LoST server delays only the calls that asked it.
2. A `lost` worker runs the same script as for any call. After everything that can refuse the INVITE (flood, ban and rate limits, sanity and input checks)
   and just before routing, it sends the query with `http_client` (synchronous). A refused INVITE is never looked up. Then come admission, the TLS gate and
   media handling as for any call; the trunk name in the reply is checked against the configured trunks again.

The wait is not a suspended transaction: Kamailio does not allow the changes to the message that media handling needs after `http_async_client` resumes.

**Workers.** `lost.workers` (default 16, at most 64) is also the most calls the group can hold at once, so the call rate that is routed by location is about

    calls per second = workers / seconds per query

16 workers answer about 160 calls a second with answers in 100 ms, and about 10 a second when every query takes 1.5 s. A call that finds every worker
waiting is **not queued**: it is processed at once and takes `default_trunk` without a query (one warning a call in the log, within the log limit). A
worker's place is given back when its call has been processed, and runs out after 10 s in any case, so a request that Kamailio ends by itself cannot use the
places up.

**While a call waits** no transaction exists yet. A retransmission of the INVITE is answered `100 Trying` and absorbed. A CANCEL is answered `200`, and when
the wait ends the INVITE is answered `487` and no call is made. These are told apart by the Call-ID, the branch of the top `Via` and the source address, so
another address cannot cancel the call. This holds until the call takes its call slot, after the query; a CANCEL that arrives in the instant between that and
the relay of the INVITE is answered `481`, as it would be for any call.

## The sidecar

`osbc-lost` is in the image (socket `osbc-lost.socket` and unit `osbc-lost.service`, user `osbc-lost`, enabled). Both start only when
`/etc/osbc-lost/osbc.json` exists. Applying a configuration with a `lost` section writes that file and the TLS copies and runs `osbc-lost-setup.service`,
which checks the configuration, writes the drop-in with the servers' addresses, and starts the socket and the service. Removing the section stops both. The setup
runs only when something the sidecar reads changes (the `lost` section, a trunk's name or `lost_uris`, the TLS files), so a server name that does not
resolve cannot block an unrelated change. A change that concerns only the sidecar restarts the sidecar and not the signalling service, so no call is dropped.

- Configuration: `/etc/osbc-lost/osbc.json`, an OSBC configuration document, validated as the renderer validates it. Without a `lost` section the sidecar exits
  with status 0.
- TLS: the files of the `tls_context` are read from `/etc/osbc-lost` under the same file names as in `/etc/osbc/tls` (root's, group `osbc-lost`, mode 0640).
  The sidecar is not in the group `kamailio`, which can read every private key of the SBC. These are copies: after replacing a file in `/etc/osbc/tls`, apply
  the configuration again, or the sidecar keeps the old one.
- Routing listens on `127.0.0.1:8095`, health and counters on `127.0.0.1:8096`. Both take a loopback IP address only (`-listen`, `-status-listen`).
- Only the user `kamailio` can connect to 8095: the unit loads the table `inet osbc_lost` (`/usr/share/osbc/osbc-lost-guard.nft`) before it starts, and does
  not start without it. It is not part of the interface firewall (`osbc-firewall`), which is absent without `interfaces` and off with `osbc.firewall=off`.
  `nft flush ruleset` removes it until `systemctl reload osbc-lost`. A restart or reload of `nftables.service` loads it again; because the unit is
  `PartOf` that service, `systemctl stop nftables` also stops `osbc-lost`. The rule names port 8095: another `-listen` port is not guarded.
- `osbc-lost.socket` loads the same table before it opens the port. The socket is not ordered after `nftables.service` (that would be an ordering cycle): where
  that service is enabled and flushes the ruleset during boot, the table is back only when the sidecar starts, and a local connection made before then is served.
- `osbc-lost.socket` holds 8095 and hands it to the sidecar, so the port stays taken while the sidecar is stopped, restarting or failing: no other local user can
  listen there, read a caller's location or name a trunk. Run by hand without the socket, the sidecar listens itself and the port is free when it stops.
- Port 8096 is open to every local user (one who binds it first costs health and counters, not routing), with at most 16 connections of its own, so it takes nothing from routing.
- `osbc-lost check` loads the configuration and TLS files. `osbc-lost dropin` prints the unit drop-in that adds the LoST servers' addresses (and, for a server
  written as a name, the name servers of `/etc/resolv.conf`) to `IPAddressAllow`; `osbc-lost-setup.service` writes it to
  `/etc/systemd/system/osbc-lost.service.d/10-servers.conf`. Addresses of a name are those at that moment: when its DNS answer changes, run
  commit the configuration again or restart the SBC, or write the servers as IP addresses. Without the drop-in no server can be reached.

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
`osbc_lost_requests_total{outcome}`, the histogram `osbc_lost_request_duration_seconds` and the gauge `osbc_lost_servers_unavailable`. `osbc-sigstatus` reads it every 30 s
and `osbc-api` turns it into alarms and metrics ([MONITORING.md](MONITORING.md), [ALARMS.md](ALARMS.md#lost-routing)). One log line per routed request: Call-ID, outcome, trunk, milliseconds; at most 200 at once and then 100 a second (the rest are counted in
`osbc_lost_log_lines_suppressed_total` and reported in the log). No location, location URI or service URN is logged or counted.

## When a call is routed by location

All of these: the `emergency` section is present, the license has `nena` and `lost`, the source is eligible, and the Request-URI is `urn:service:sos` (or a
sub-service) or a configured emergency number. `Priority` or `Resource-Priority` alone is not enough: a callback must not be rerouted. `test.sos` is queried,
without the emergency exemptions. A service URN from a source that is not eligible is refused (403), as without `lost`.

### A trunk whose calls follow the rules

A call taker who dials 911 has the call handling system send an emergency call **out**. The location in it (or none) leads to the PSAP the call taker sits in, so
the location lookup, or `default_trunk`, can send the call straight back to the same system. `emergency_by_rules` on the trunk of that system prevents it: a call
from this trunk to a number of `emergency.numbers` is not looked up, and follows the routing rules and `routes[]` as if there were no `lost` section. Write the
rule that sends it to the ESInet:

```json
"trunks": [{"name": "chs", "host": "203.0.113.20", "port": 5060, "transport": "udp", "emergency_by_rules": true}],
"routing": [{"name": "sos-out", "pattern": "911", "from_trunks": ["chs"], "to": ["esinet"]}]
```

- Off by default. It is refused without the `lost` section, and for a trunk that cannot be told by its address (a host name without `sources`, or an address
  another trunk sends from too): the call could not be told from one that must be looked up.
- Only a dialled number follows the rules. A service URN (`urn:service:sos`, and the test service) has no number that a rule could read, and is still routed by
  location, also from this trunk.
- The call stays an emergency call, with the limits, the reserve and preemption of one. Its i3 log has a `Route` event with the cause `route` and no `LostQuery`
  or `LostResponse`; its call record names the trunk it went to, as for every call.
- The call is **not** routed by its location, and the ESInet may send it back. If it comes back with the same Call-ID (a proxy sent it), the SBC refuses it with
  `482 Loop Detected`. The ESInet then hands a failure to the SBC, and the caller gets that reply: a `482` or `483` does not move a call to another trunk, unless the
  rule has several trunks in `to` and names the replies in `failover_on`. If it comes back as a new call (the ESInet has a session controller of its own), the SBC
  takes it as any call from the ESInet, looks its location up, and may offer it to the call handling system. `Max-Forwards` ends a longer loop with `483`, as long
  as the other systems count it down.

## Location

In this order: the PIDF-LO part named by `Geolocation: cid:`, else any PIDF-LO part, else a `geo:` URI. A location by value always wins: it is used and nothing is fetched. Location by reference is described
[below](#location-by-reference). A DOCTYPE is refused, and size and depth are bounded. Location is never logged.

### Location by reference

A request with no location by value and a Geolocation URI `https://host:port/path` is dereferenced (RFC 6753, an HTTPS GET with `Accept: application/pidf+xml`)
when, and only when, `host:port` is one of `lost.dereference_hosts`. Without that list nothing is ever fetched: the call goes to the default trunk with the reason `by-reference`.

- Only the first reference of an allowed host is fetched, once. `http`, `sip` and `sips` references are not dereferenced (SIP and PRES SUBSCRIBE are not built), and
  neither is one with credentials or a fragment, or of another host or port. A host is compared without regard to case, with its port written.
- The address is checked as for an ECRF (loopback, link-local, unspecified, multicast, metadata and tunnel addresses are never dialled), the certificate is verified against
  the CA of `tls_context`, and the client certificate of the SBC is not sent. No proxy, no redirect (a redirect ends in `redirect`).
- The answer must be `200` with `application/pidf+xml`, at most 128 KiB, and a PIDF-LO that the same parser reads as a location in a request (no DOCTYPE). Anything else ends
  in `bad-location`; a status other than 200, a refused or untrusted connection in `unreachable`; no answer in time in `timeout`.
- The fetch has at most half of the total time (and `timeout_ms`), so the query that follows keeps its share. Calls with the same reference share one fetch; fetches have 16 places of
  their own, apart from the queries (a slow location server makes further references fail with `overload` and never takes a place from a call that carries its location). The fetched
  location is not cached (a caller may move); the answer of the ECRF is, by location, as for a location by value.
- A host is compared in one form (an address as written by Go's `netip`, a name in lower case), so two spellings of one address are one.
- The caller chooses the path and query of the URI on a listed host: list only a location server whose GET endpoints are safe to call, and never an administration interface.
- The unit's drop-in (`osbc-lost dropin`) allows the addresses of the location servers as it does those of the ECRFs.

Not done: a SIP or PRES SUBSCRIBE dereference, a HELD request of the SBC's own to a location information server, and a location server that needs credentials.

## Query and mapping

`findService`, geodetic-2d or civic, with the call's service URN (or the configured `service`), `recursive="true"`, boundary by reference.

The returned `<uri>` is matched, normalised and exact, against each trunk's `lost_uris`. This is not RFC 3261 URI equivalence: a URI with one parameter
more is another URI. No DNS lookup is done, and no LoST or HTTP redirect is followed. The
Kamailio script checks the name again and uses the trunk's normal setup (call admission, TLS gate, media).

## Failure

A fresh answer; else an unexpired cached one; else a bounded stale entry; else `default_trunk` (timeout, error, unmapped URI, no location, overload, sidecar
down, every worker waiting). LoST never rejects a call. The trunk that is chosen applies its own limits; where it would refuse the call, or fails it, the call overflows (next section).

## Overflow

A call routed by location whose chosen trunk is not `default_trunk` goes to `default_trunk` instead of failing, **once**, in two cases:

1. **Before anything is sent.** The chosen trunk would refuse the call: it is at `max_calls`, over `max_cps`, has no verified TLS certificate, or has no address that is up.
   The call is set up again for the default trunk (admission, TLS gate, media as for any call to it), with the Request-URI the caller sent (the chosen
   trunk's rewrite is undone). Counter `lost_overflow_cac`; the chosen trunk's refusal counters are not raised, the call was not refused.
2. **After the INVITE was sent.** The chosen trunk (after its own alternate addresses, which every call routed by location, the default trunk's included, also tries on 500 and 504) answers 408, 500, 503 or 504 (a proxy in front of a PSAP says 500 and 504 for 503 and 408), or does not answer within 3 s, and has not rung
   (no provisional reply but 100). The call keeps its call slot and its media session and goes to the default trunk as a new branch; its call count moves from
   the chosen trunk's profile to the default trunk's. The 3 s are the chosen trunk's only: the default trunk has the normal timers. Counter `lost_overflow_setup`. A call that rang is not sent on (it would ring twice), and a cancelled
   call is sent nowhere. The caller is told 500 where the last trunk said 503 (a proxy does not forward 503), 408 as it was.

   The media session was offered with the chosen trunk's settings, so the default trunk must have the same media flags, media realm and address family; the
   default trunk's own admission must pass as well (no preemption here). If not, nothing is changed, the call fails as it would have, and `lost_overflow_unavailable` is raised.

**Known limit.** When the chosen trunk gave no answer at all, no CANCEL is sent to it (it never sent a provisional reply); if it answers with a late 200, that answer can still be relayed, as with the alternate addresses of a trunk. Keep the chosen trunk's own timers short.

**No loop.** The first case is marked before the setup is repeated; the second moves the call's state on before it asks, so a second failure finds it used. With
both trunks refusing, each sees one INVITE. When the chosen trunk is the default trunk there is nothing to overflow to. **Retransmissions** of the caller's
INVITE are absorbed by the transaction (no further INVITE goes anywhere), and a **CANCEL** goes to the trunk that has the call at that moment.

**Order with preemption.** An emergency call (strong marker) that finds the chosen trunk at its limit first ends a regular call on that trunk when the trunk's registry holds
one (the PSAP of the location is where the call belongs). When the registry is empty the call overflows to the default trunk, where that trunk's own admission,
preemption included, applies. A weak marker never preempts, so it overflows. (The look at the registry is read only; if the call that it saw has gone by the time
the call is accepted, the call is moved to the default trunk at that point, with the media session it has, as in the second case; it is refused with 503 "Emergency Call Failed" only when that is not possible either. If the default trunk is at its limit too, the call ends a regular call there, once.) Preemption done on the chosen trunk before an overflow is by design not undone. A move made by the gate is counted as `lost_overflow_setup` only when the call can be sent: where the default trunk's send socket cannot be set (a render with several listen addresses) the call is refused and counted `lost_overflow_unavailable` (it was counted as set up before 2026-12-10). A call that could not overflow raises `lost_overflow_unavailable` (and `lost_overflow_unavailable_emergency` for an emergency call, which counts as an emergency refusal).

Not overflowed: a call that was not routed by location, and a call that the chosen trunk refuses for another reason than the four of the first case.

## Limits

- Timeouts: 800 ms per server (`timeout_ms`), 1.5 s in total, 2 s in Kamailio. With more than one server, one server gets at most 1 s (two thirds of the total),
  so that there is time to ask the next.
- Circuit breaker: after 3 failures in a row a server is probed (`listServices`), and one that fails the probe is not asked until a probe succeeds. A server that
  answers probes but lets 3 different queries in a row run out of time is skipped too: a call is then answered at once (the next server, else the default trunk),
  and one query a probe interval still goes to it, until one is answered in time. There is also a cap on queries in flight.
- Cache: keyed by service URN and exact location; `expires` and `NO-CACHE` are honoured, `NO-EXPIRATION` is capped (`max_cache_seconds`); bounded in size.
- TLS: HTTPS with CA verification, optional mutual TLS; HTTP only with `insecure_http`. The unit may reach only localhost, the ECRFs and the location servers.
  Validation refuses server addresses that are written as this host, link-local or a metadata service; the sidecar must also check the address it connects to,
  since a host name can resolve to one.

## Request-URI sent to the trunk

Per trunk, `emergency_request_uri`: `keep` (default) leaves the service URN and adds a `Route` to the trunk; `rewrite` sends `sip:911@trunk` for
`urn:service:sos` and its sub-services. With either setting a call that was dialled as a number keeps that number (`sip:NUMBER@trunk`), and
`urn:service:test.sos` stays the URN with a `Route`: a test or address-verification call must not reach the PSAP as a 911 call. The `Route` names the trunk as it is configured: a trunk with a host name by that name, whatever address the call is sent to. When the trunk has alternate addresses, the `Route` of each attempt names the address that attempt goes to.

## License

Without `nena` and `lost`, a configuration with a `lost` section is not rendered and the running configuration is kept, as for the emergency class.

## Observability

The sidecar counts outcomes and latency and logs one line per call with the Call-ID, the outcome and the trunk. The signalling service logs a warning when it
gets no answer or has no free worker, and counts them (`lost_default_noanswer`, `lost_default_noworker`) with the overflows (`lost_overflow_cac`, `lost_overflow_setup`,
`lost_overflow_unavailable`). The alarms `lost.unreachable`, `lost.default_routing` and `lost.unmapped_uri` and the sidecar's counters are described in
[ALARMS.md](ALARMS.md#lost-routing) and [MONITORING.md](MONITORING.md); the state travels from the sidecar by the status file of `osbc-sigstatus`, like the other
alarms of the signalling service.

## Order of work

1. Configuration, validation, license gate (done).
2. The LoST library (done).
3. The sidecar, its unit and TLS (done).
4. Accept service URN calls (done).
5. Packaging, the `lost` workers in Kamailio, installing the sidecar's configuration, TLS files and drop-in, integration tests (done).
6. Overflow, alarms, metrics (done).
7. Location by reference: HTTPS dereference of allow-listed hosts (done; SIP and PRES SUBSCRIBE not built).
8. Lab and load runs (done 2026-12-10, the two sections below), operator documentation.

The call generator's LoST server simulator is the test target; it does not simulate a location server yet. Dereferencing and the i3 logging service stay planned.

## Lab run (the call generator's LoST simulator)

`go test -count=1 -tags integration -run TestLoSTLab ./internal/render` runs the real SBC image with the real sidecar (`insecure_http`, plain HTTP, no authentication) against the lab
simulator at `http://172.0.0.92:3100/lost`. It is opt-in: it runs only with `OSBC_LOST_LAB=on` (the lab's `172.0.0.0/16` is publicly routable address space), and is skipped, with the reason, when `/lost/health` does not
answer or its body is not `{"service":"LoST Simulator"}`, before any query is sent (`OSBC_LOST_LAB_URL` names another simulator). The simulator is shared, so the test never clears its log or changes its settings: each call carries its own Call and Incident IDs and the log is read by them.
The PIDF-LO bodies are those of the call generator's HELD built-in data (`test/siprobe/labpidf.go`).

What the simulator answered on 2026-12-10, and the trunk each answer reached (the trunks' `lost_uris` are the first URI of each answer; the simulator also sends a `tel:` URI, which the SBC does not match):

| Location sent (PIDF-LO of) | Profile | Simulator's mapping | Trunk |
|---|---|---|---|
| Independence, civic address (3195550101) | civic | Independence 911: `sip:911@psap.independence-civic.example.org` | psap-b |
| Jesup, civic address (3195550104) | civic | Jesup 911: `sip:911@psap.jesup-civic.example.org` | psap-r (rewrite to `sip:911@trunk`) |
| Independence, Point (3195550101) | geodetic-2d | Buchanan County 911: `sip:911@psap-poly.buchanan-ia.example.org` | psap-c |
| Circle, 1.5 km (3195550103-1) | geodetic-2d | the same county mapping | psap-c |
| Winthrop, civic address (3195550106) | civic | Iowa Fallback 911: `sip:911@fallback.iowa-civic.example.org` (no trunk has it) | carrier-a (default); sidecar outcome `unmapped-uri`, the counter that raises `lost.unmapped_uri` |
| Lamont, Point (3195550108) | geodetic-2d | `notFound` | carrier-a (default); sidecar outcome `rejected` |
| any, simulator address blackholed in the container | | no answer | carrier-a (default) at once; outcome `unreachable` |

Checked: the simulator receives exactly one query for a call, carrying `emergencyCallIncidentId` with the INVITE's Call and Incident IDs; a second call from the same location is
answered from the cache (no second query); two jurisdictions reach different trunks. A document with both a Point and a civic address is queried with the first of them in the
document (the built-in documents list the Point first, so as they are they are queried as geodetic and reach the county mapping, not the city's).

Not done: the simulator has no TLS, so the HTTPS and mutual TLS paths are not exercised against it; it cannot be made to answer a LoST redirect to a server of its own, so
redirect handling is covered by the unit tests only; the `lost.*` alarms themselves are not raised in this run (the alarm engine is not in the image under test): the test checks the
sidecar counter each alarm is decided from.

## Load check

`OSBC_LOST_LOAD=1 go test -count=1 -tags integration -run TestLoSTLoad -v ./internal/render` (a few minutes) runs service URN calls through the SBC container, with the sidecar and a fake LoST
server (it listens on the container's bridge address, not on loopback) that answers after a set latency (not the lab simulator; not run on the VRTX or any lab hardware). Each call has a location of its own, so no call is served from the cache,
and the trunks refuse each call at once, so none is held: the load is the call setup path. In-flight queries are the rate times the latency: 33 calls a second (6000 calls of three
minutes) and a 1.5 s ECRF is 50 queries at once; a surge of 100 a second (6000 calls set up within a minute) is 120 to 150.

Result of 2026-12-10 (12 s of calls each, Docker on a 6-core Mac, one run each):

| Workers | `timeout_ms` | ECRF latency | Calls a second | Routed by location | Went to default | Wait for the trunk, p50 / p99 |
|---|---|---|---|---|---|---|
| 16 | 800 (default) | 1.5 s | 33 | 0 of 396 | 396 | 1 ms / 805 ms |
| 16 | 1500 | 1.2 s | 33 | 160 | 236 (no free worker) | 2 ms / 1.2 s |
| 64 | 1500 | 1.2 s | 33 | 396 | 0 | 1.20 s / 1.22 s |
| 64 | 1500 | 1.2 s | 100 | 640 | 560 (no free worker) | 1.20 s / 1.21 s |
| 64 | 1500 | 1.5 s | 33 | 0 of 396 | 396 | 2 ms / 1.5 s |

Every call reached a trunk in every run. What saturates, in this order:

1. **The workers.** A worker waits for the answer, so the calls routed by location a second are at most workers divided by the latency: 16 / 1.2 s = 13 a second (160 of 396 in
   12 s), 64 / 1.2 s = 53 a second (640 of 1200); the rest go to the default trunk at once (`lost_default_noworker`). The default of 16 workers cannot carry the target's
   33 calls a second at any ECRF latency above 0.5 s; 64 (the most) carries it at any latency the sidecar allows (64 / 1.5 s = 43 a second), but not the surge of 100 a second.
2. **The wait the sidecar allows.** `timeout_ms` is at most 1500 and the total is 1.5 s: an ECRF that takes 1.5 s answers after the sidecar has given up, and one that takes 800 ms
   or more gives up under the default. With the default, a few queries time out (23 of 396) and the breaker then opens, so the later calls go to the default trunk at once
   (outcome `unreachable`, not `timeout`). Plan for an ECRF that answers within about 1.2 s, and set `timeout_ms` to 1500 with 64 workers for the target.
3. **Not the sidecar and not Kamailio.** CPU over the runs: Kamailio 3 to 9 percent of one core, the sidecar 0 to 2 percent; the sidecar's cap of 6000 queries in flight is far from
   150. The cost of a call here is a worker's time.

On the hardware the figures will differ; this run shows the shape (workers over latency) and not the capacity of the SBC.
