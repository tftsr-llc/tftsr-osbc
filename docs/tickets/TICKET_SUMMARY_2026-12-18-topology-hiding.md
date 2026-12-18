# Topology hiding (NENA-safe)

## Description
The SBC passes the Via, Record-Route and Contact of one side to the other, so a trunk sees the addresses of the caller's network and the caller sees
those of the trunk's. This adds an optional `topology_hiding` section that hides internal addresses only (owner decision of 2026-12-10): the
Kamailio `topoh` module masks the three headers with the SBC's own listen address. It is not a full route-set encoding, and the NENA header and
body-part guarantees keep holding.

## Acceptance Criteria
- Off by default; with the section absent nothing of it is rendered.
- With it on, no address of the other side shows in Via, Record-Route or Contact of a request or answer, and the dialog (ACK, re-INVITE, BYE) goes on.
- NENA headers and body parts (also multipart shapes and retransmissions) cross unchanged.
- Forged or made-up masked values reach nobody, and the call's own BYE still ends it.
- More than one Contact is cut to the first; a trunk with `redirects: pass` is refused when hiding is on.
- IPv4 and IPv6 mask addresses start the module.
- The mask key is never in the main configuration: a pair derives it from the session password, a single node keeps a random key (0600).
- The documentation says plainly that this is obfuscation, not encryption.

## Work Implemented
- `internal/config/topology.go` (section, validation, redirects refusal), `Shared` part, configdoc, golden file, CLI completion.
- `internal/render/topology.go`: module head, key file `topology-secret.cfg` (group kamailio, 0640), refusal of a missing or bad key; script changes
  (Record-Route dropped from relayed in-dialog requests, `TOPO_ONE_CONTACT`).
- `internal/ha/topologykey.go`, `cmd/osbc-apply/topology.go`: key derivation and storage.
- `test/siprobe/topology.go` and cases: topology, forged values, more than one Contact, NENA under hiding.
- Docs: `docs/TOPOLOGY.md`, `EMERGENCY.md`, `CONFIG.md`, `TESTING.md`, `ROADMAP.md`, `PARITY-MATRIX.md`.
- Changed existing tests: the configdoc full sample trunk uses `redirects: block` (was `pass`) and its golden file was regenerated.

## Testing Needed
- Unit: `go test ./...`, `make lint` (also with `--build-tags integration`).
- Live (VM, image rebuilt from the tree): the topology, control, mutation, forged, contacts, NENA-under-hiding and module-start tests.
- Whole render suite with hiding forced on (`OSBC_IT_TOPOLOGY=1`): only tests that read the masked headers or need `redirects: pass` fail, by design.
- Full six-package suite on the final commit.
- Open owner decision: `topoh` is weak, deterministic obfuscation (calls of one device are linkable); `topos` would store the headers instead.
