# tftsr-osbc

TFTSR open-source virtual SBC: an AudioCodes Mediant VE-class session border controller built on Kamailio and
RTPEngine, with a full NENA i3 Border Control Function (BCF) and standard enterprise SBC features.

Deliverables: bare-metal ISO, qcow2 VM image, web GUI, AudioCodes-style CLI, documented REST API, offline-signed
licensing with a separate license-server image, and active/standby HA.

Status: **M1 Foundation in progress.** See [docs/ROADMAP.md](docs/ROADMAP.md).

## Docs

- [Roadmap and milestone status](docs/ROADMAP.md)
- [Architecture](docs/ARCHITECTURE.md)
- [AudioCodes parity matrix](docs/PARITY-MATRIX.md)
- [Licensing and free tier](docs/LICENSING.md)
- [API](docs/API.md), [CLI](docs/CLI.md), [Operations](docs/OPERATIONS.md)

## Development

- `make test`: go test -race ./...
- `make lint`: go vet, gofmt, golangci-lint

Go 1.27. Base OS for images: Rocky Linux 9 (RHEL build is an opt-in workflow).
