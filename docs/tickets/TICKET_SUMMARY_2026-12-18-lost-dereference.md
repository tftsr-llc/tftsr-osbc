# Location by reference for LoST routing (HTTPS dereference)

## Description
A 911 call may carry its location as a URI (a Geolocation header with an `https:` URI) instead of a PIDF-LO. The LoST sidecar sent such a call to the
default trunk with the reason `by-reference`. It now fetches the location from a location server the operator has listed, then routes by it as for a location by value.

## Acceptance Criteria
- Nothing is fetched unless `lost.dereference_hosts` lists the URI's `host:port`; the call then goes to the default trunk as before.
- A location by value always wins; only the first allowed `https` reference is fetched, once; `http`, `sip`, credentials, fragments, other hosts and ports are never fetched.
- The connection goes only to an address an ECRF may have, over verified TLS, with no client certificate, no proxy and no redirect.
- The answer must be 200, `application/pidf+xml`, at most 128 KiB and a PIDF-LO without a DOCTYPE; anything else goes to the default trunk with a named reason.
- The fetch has at most half of the total time and places of its own (16); calls with the same reference share one fetch. A call is never held longer than before.
- The sidecar unit's network allow-list covers the location servers.

## Work Implemented
- `internal/lost`: `Config.DereferenceHosts`, `derefTarget`, the shared `fetchLocation` (`dereference.go`), a second HTTP client without the client certificate, the shared budget in `Route`.
- Security review: no high finding; three smaller ones fixed (fetch deduplication and own places, time cap, one form of a host). The caller's path and query on a listed host are documented as a limit.
- `internal/config`: `lost.dereference_hosts` (at most 8, `host:port`, same refusals as a server, needs a `tls_context` with a `ca_file`); configdoc golden updated, with a
  copy of the old document that still imports.
- `cmd/osbc-lost`: the hosts reach the router; the drop-in allows their addresses.
- Documentation: LOST.md (Location by reference), CONFIG.md, ROADMAP.md.

## Testing Needed
- Unit (done): allowed and not allowed hosts, URL shapes, value over reference, ten failure modes of the location server, shared budget, untrusted certificate,
  forbidden addresses, in-flight limit, config validation, drop-in.
- Live (done): the real sidecar and a TLS location server in the probe: a listed server routes the call; another port, a redirect, a non-location answer and a reference next to a geo URI behave as specified (`TestLoSTFetchesALocationByReferenceFromAListedServerOnly`).
- Full six-package suite on the pushed commit.
