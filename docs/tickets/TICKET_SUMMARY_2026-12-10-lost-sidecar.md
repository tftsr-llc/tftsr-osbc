# LoST routing, slice 3: the osbc-lost sidecar

## Description

A loopback-only service, `osbc-lost`, that takes what an emergency call's SIP request says about its location and answers with the name of a configured trunk
or the reason there is none. A later slice makes the signalling service call it. Routing is not active: a configuration with a `lost` section is still refused.

## Acceptance Criteria

- Listens on a loopback address only; request size, headers, concurrency, connections and read timeouts are bounded.
- The reply is only `trunk=NAME` or `reason=WORD`.
- Health endpoint and counters (outcome, latency) without location or URIs; location is never logged.
- Unprivileged, hardened unit that starts only when a configuration is installed; network limited to loopback plus the addresses in a generated drop-in.
- TLS with the context's CA and optional client certificate.
- A `lost` configuration is still not rendered.

## Work Implemented

- `cmd/osbc-lost`: `run`, `check`, `dropin`; `POST /v1/route` on 8095; `GET /healthz` and `GET /metrics` on 8096 (docs/LOST.md).
- `osbc-lost-guard.nft`: only user `kamailio` may connect to 8095; idle connections closed after 2 s; the call log is rate-limited.
- `internal/lost`: `Dialable`, used by the drop-in.
- `osbc-lost.service`, user and group 256, `/etc/osbc-lost`, image build and appliance check.

Reachable now: only a hand-installed `/etc/osbc-lost/osbc.json` starts the service, and only the user `kamailio` can ask it to route. The SBC does not call it.

## Testing Needed

- Done: unit tests with the race detector, lint, `go vet -tags integration ./...`, and a run of the binary against a local LoST stand-in over mutual TLS.
- Not done: the unit under a real systemd (sandbox, `IPAddressAllow` drop-in, `SocketBindAllow`); an image build; `make integration`.
- Before Kamailio calls the sidecar: hold port 8095 from boot (systemd socket unit), so no other local user can answer in its place.
- Slice 5: the applier installs the configuration, TLS files and drop-in; end-to-end calls.
