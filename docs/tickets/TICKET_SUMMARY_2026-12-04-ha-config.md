# HA configuration section (M4.1, first part)

## Description
A node of a pair of SBCs needs its place in the pair in the configuration: its id, the two heartbeat paths, the virtual addresses, the gateway it probes and how it powers the peer off.

## Acceptance Criteria
- An `ha` section is validated against the interfaces: the HA link and the management link carry the two paths, the virtual addresses are on a service link and are no node's own address, the gateway is on a service network, the BMC is on the management network.
- The BMC credentials are never in the configuration: only the path of a file directly in `/etc/osbc/ha/`; a document with a password field is refused.
- The policy when the peer cannot be fenced is required (no default); the heartbeat times are bounded.
- The section is host-bound in an export, and the render refuses it without the `ha` license.

## Work Implemented
`internal/config/ha.go` and its tests (every refusal listed), the export sections and the golden document (a new optional section), the secret-field review list, the license check in the render (with a mutation check), `docs/CONFIG.md`, the roadmap.

## Testing Needed
Unit tests and lint pass. Nothing reads the section yet: the heartbeat, the address, the fence and the pairing checks are the later slices (M4.1 rest, M4.3 to M4.7).

## Security review
No blocker (nothing acts on the section yet). Fixed after the review: a virtual address that is a router of a link, an IPv6 subnet anycast virtual address, a gateway, a heartbeat peer or a BMC address that is a network or broadcast address or a router, a BMC address that is the peer node's own address, a fence user that may begin with a dash or be 32 long (now 16, the IPMI limit); each refusal is tested for its own reason and 16 mutants of the rules are killed. Recorded for the later slices (roadmap M4.1): authenticated heartbeats with node-id and source checks, hardened reading of the credentials file, a fence that checks the BMC is not its own, binding the virtual addresses, license loss on a running pair. The decision not to redact the BMC address, user and path from the export is confirmed: they are not secrets, and redaction would break read-modify-write through the candidate API.
