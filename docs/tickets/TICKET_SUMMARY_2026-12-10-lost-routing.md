# Ticket summary: LoST routing in the call path (2026-12-10)

## Description

Route eligible emergency calls by the caller's location: wire the `osbc-lost` sidecar into the Kamailio call path (design slices 4 and 5).
Stacked on the sidecar change (PR #175).

## Acceptance Criteria

- With a licensed `lost` section, `urn:service:sos[.x]` and configured emergency numbers from eligible sources go to the trunk of the LoST answer.
  `Priority` or `Resource-Priority` alone does not.
- LoST never rejects a call: no location, unmapped URI, slow, down or hostile server, dead, hung or garbage sidecar and busy workers all take `default_trunk`.
- A slow LoST server does not consume the processes that receive SIP.
- CANCEL and retransmissions during the wait are handled.
- The sidecar's port cannot be taken by another local user.
- A configuration without `lost` renders byte-identical to before.

## Work Implemented

- INVITEs routed by location are handed from `core:pre-routing` to their own `sworker` group (`lost.workers`, default 16, at most 64), which queries the
  sidecar and then runs the normal call script. A call beyond the workers is not queued: it takes `default_trunk`.
- Per-trunk Request-URI: keep the service URN with a `Route` (default) or rewrite `urn:service:sos[.x]` to `sip:911@trunk`; dialled numbers and `test.sos` are never turned into 911.
- The workers' places expire, so a request that Kamailio ends by itself cannot disable LoST routing.
- Apply installs the sidecar's configuration and TLS copies; `osbc-lost-setup.service` writes the drop-in and starts or stops the socket and service.
- `osbc-lost.socket` holds `127.0.0.1:8095`.
- Sidecar: a server that times out on 3 different queries is skipped even when it answers probes; with several servers one gets at most 2/3 of the total time.
- The "not implemented" refusal is removed from the renderer and the configuration store.
- Image: `kamailio-http_client` added.
- Documentation updated.

## Testing Needed

- Done: unit and render tests; live tests with a fake LoST server and a fake sidecar in the real image (with mutation checks), including failover
  and TCP; the units under systemd; lint; race tests; renders without `lost` compared byte for byte with the base branch.
- Open: the full `make integration` run, lab and load runs, an ECRF interoperability test.
- Not built (later slices): overflow from the chosen trunk to `default_trunk`, `lost.*` alarms and metrics scraping, location by reference.
