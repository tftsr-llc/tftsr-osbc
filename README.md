# OSBC: Opensource Session Border Controller

OSBC (this repository, `tftsr-osbc`) is a TFTSR open-source virtual SBC: an AudioCodes Mediant VE-class session
border controller built on Kamailio and RTPEngine, with a full NENA i3 Border Control Function (BCF) and standard
enterprise SBC features. It is meant for mission-critical sites such as 911 call centres.

Deliverables: bare-metal ISO, qcow2 VM image, web GUI, AudioCodes-style CLI, documented REST API, offline-signed
licensing with a separate license-server image, and active/standby HA.

Status: **M1 Foundation in progress.** See [docs/ROADMAP.md](docs/ROADMAP.md).

## What works today

- **Call routing:** prefix routes to UDP/TCP trunks, topology-independent dialog handling, call-slot accounting,
  configurable ring and call timers ([CONFIG.md](docs/CONFIG.md)).
- **Media anchoring:** RTPEngine relays every call's media; the SBC refuses any SDP (or other body) that would
  expose a media address other than its own, including ICE candidates, and fails closed
  ([the egress checker](docs/CONFIG.md#the-egress-checker-osbc-egressjs)). MSRP and nested multipart are refused
  until they are supported.
- **Source ACL and flood protection:** deny-by-default allow list (trunks, by address or FQDN, plus `allowed_sources`: IPs, CIDRs of any width, FQDNs), per-source and
  global INVITE limits with bans for unknown sources, 503 with Retry-After for trusted ones, rate-limited
  warnings and an explicit shared-memory size; host names are resolved by a timer, never on a call ([CONFIG.md](docs/CONFIG.md#security-source-acl-and-flood-limits)).
- **Emergency class (licensed, `nena`):** an INVITE with an emergency marker from a configured trunk address is exempt from the INVITE limits and has its own cap ([EMERGENCY.md](docs/EMERGENCY.md)).
- **Deploying a configuration:** `osbc-render -config osbc.json -root /` validates the document (unknown fields are
  refused), renders the Kamailio files and installs them atomically under `/etc/kamailio` and `/etc/sysconfig`
  ([CONFIG.md](docs/CONFIG.md#installing-the-generated-files-osbc-render)).
- **Config model and renderer:** a validated JSON configuration is rendered into Kamailio files and checked with
  the real `kamailio -c`; the whole flow is exercised by a real-stack integration suite (`make integration`).

Not built yet (see the roadmap): TLS, NENA i3 services (LoST, HELD, SIPREC), the API, CLI and GUI, licensing, HA,
configuration export/import, in-place upgrades from a mounted ISO (never from the internet), NIC roles (management, service, HA), the images, and the MSRP relay.

## Docs

- [Roadmap and milestone status](docs/ROADMAP.md)
- [Architecture](docs/ARCHITECTURE.md)
- [AudioCodes parity matrix](docs/PARITY-MATRIX.md) and the [gap analysis](docs/AUDIOCODES-GAP-ANALYSIS.md)
- [Licensing and free tier](docs/LICENSING.md)
- [API](docs/API.md), [CLI](docs/CLI.md), [Operations](docs/OPERATIONS.md)

## Development

- `make test`: go test -race ./...
- `make lint`: go vet, gofmt, golangci-lint

Go 1.27. Base OS for images: Rocky Linux 9 (RHEL build is an opt-in workflow).
