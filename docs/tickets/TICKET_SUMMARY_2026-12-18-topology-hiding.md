# Topology hiding (NENA-safe)

## Description
The SBC passes the Via, Record-Route and Contact of one side to the other, so a trunk sees the addresses of the caller's network and the caller sees
those of the trunk's. This adds an optional `topology_hiding` section that hides internal addresses only (owner decision of 2026-12-10). Security came
first (owner decision of 2026-12-18), so the first design, Kamailio's `topoh` module (a fixed, key-based obfuscation in which the masked values of one device
can be linked and forged), was replaced: the SBC keeps the real values in its own state and gives each side its own address. It is not a full route-set
encoding, and the NENA header and body-part guarantees keep holding.

## Acceptance Criteria
- Off by default; with the section absent nothing of it is rendered.
- With it on, no address of the other side shows in Via, Record-Route or Contact of a request or answer, and the dialog (ACK, re-INVITE, BYE, in-dialog
  OPTIONS) goes on, in a call through UDP, TCP or TLS.
- Nothing of the hiding is made from the address in a message: there is no key and no module, so there is nothing to forge or to break by guessing.
- NENA headers and body parts (also multipart shapes and retransmissions) cross unchanged.
- Forged addresses in a request of the call, extra Via lines in an answer, a late copy with another CSeq, and a request with no entry reach nobody, and the
  call's own BYE still ends it.
- More than one Contact is cut to the first; a trunk with `redirects: pass` is refused when hiding is on.
- What is kept is bounded in size, length and time, and it is copied to the other node of a pair.
- The documentation says plainly what is kept, what is not rewritten and the limits.

## Work Implemented
- `internal/config/topology.go` (section, validation, redirects refusal), `Shared` part, configdoc, golden file, CLI completion.
- `internal/render/kamailio.go` and `topology.go`: the `topo` table (replicated over DMQ in a pair), `TOPO_OUT`, `TOPO_IN`, `TOPO_LATE`, `TOPO_APPEND`,
  `TOPO_CONTACT`, the checks of the answers and the end of the dialog.
- `test/siprobe/topology.go` and cases: topology, forged values, more than one Contact, edges, NENA under hiding; a probe that says which step failed.
- Docs: `docs/TOPOLOGY.md`, `EMERGENCY.md`, `CONFIG.md`, `TESTING.md`, `ROADMAP.md`, `PARITY-MATRIX.md`.
- Changed existing tests: the configdoc full sample trunk uses `redirects: block` (was `pass`) and its golden file was regenerated; tests that cannot hold while a
  verification run forces the hiding are left out in that run.
- A security review of the design: its findings (a reset of the direction, extra Via lines, table growth and length caps, a collision of fork tags, the
  dialog end by Call-ID, a late copy that must be dropped, a stricter URI pattern, the Record-Route pattern, in-dialog OPTIONS) were fixed test first.

## Testing Needed
- Unit: `go test ./...`, `make lint` (also with `--build-tags integration`).
- Live (VM, image rebuilt from the tree): the topology, control, mutation, forged, edges, contacts, pair and NENA-under-hiding tests.
- Whole render suite with hiding forced on (`OSBC_IT_TOPOLOGY=1`).
- Full six-package suite on the final commit.
- Note for the owner: a single SBC does not keep calls over a restart (the table is in memory); a pair copies it to the other node.
