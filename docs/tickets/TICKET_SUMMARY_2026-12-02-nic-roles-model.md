# Network interface roles: the model (slice 1)

## Description
The SBC must keep its networks apart: management, service (signaling and media) and the HA link. The owner decided that the SBC also configures the host's network (bonds, VLANs, addresses) and renders the per-role firewall. This ticket is the design of the whole item ([docs/NETWORK.md](../NETWORK.md)) and its first slice: the configuration model and its validation.

## Acceptance Criteria
- `interfaces[]` describes ethernet, VLAN and bond links with a role (`management`, `service`, `ha`), addresses with prefix lengths, a gateway and an MTU; unknown fields are refused.
- Exactly one management link, at least one service link, at most one HA link; a link with an address has a role and the reverse; carriers (bond members, VLAN parents) have neither; no address twice, no overlapping networks between links, no loopback/multicast/link-local addresses, gateways on the link's network.
- With interfaces, `listen.address` is an address of a service link that carries signaling and every media address one that carries media; the management and HA addresses can be neither.
- Without interfaces nothing changes.
- The section is part of export and import, host-bound; documents made before it still import.

## Work Implemented
- `internal/config/interfaces.go` (model, validation, address lookups by role), `config.go`, `internal/configdoc` (the section, host-bound, a new golden document with the old one kept), API and CLI expectations, `docs/NETWORK.md`, `docs/CONFIG.md`, `docs/ROADMAP.md`.

## Testing Needed
- `go test -race ./...`, `make lint`, `make integration`.
- Slices 2 to 5 (firewall, host network through NetworkManager with commit-confirm, several service links, the HA link) are separate tickets.
