# Quiesce and resume the standby from the active node

## Description
The operator of a pair uses the management address, which always lands on the active node. The active node is never quiesced (owner decision), so the Maintenance page was a dead end: it said to switch over first. After a switchover the quiesce was also refused because the `ha.failover` notice of the node that handed over was still up. The interface of the pair must be one interface.

## Acceptance Criteria
- From the Maintenance page of the active node the operator can quiesce the standby with an answer code, and resume it.
- The standby carries the command out with its own maintenance helper, so its rules still apply (fresh standby, healthy pair).
- Only the active node can send it; a standby can never quiesce the active node. It is authenticated by the pair key, needs `maintenance.manage`, is audited on both nodes, and adds no account or credential.
- Refusals say why: not the active node, peer offline, peer not the standby, the standby's own refusal, no answer.
- A node that handed over is no longer refused for `ha.failover`; a quiesced standby still never takes over.
- Docs updated.

## Work Implemented
- `internal/maint`: `ha.failover` is not trouble on a standby; the active-node refusal text points to the new button.
- `internal/cfgstore`: op `maint` (quiesce with code 100-699, or resume), plain class only, standby only, reasons begin `maint: `.
- `internal/replica/maint.go`: `AskMaint`, `PeerRefused`, `ErrPeerUnreachable` (an outcome that is not known counts as no answer).
- `internal/api`: `POST /v1/maintenance/peer/quiesce` and `/peer/cancel`, `Maintenance.CarryOut` (same one-at-a-time lock as the local quiesce).
- `cmd/osbc-api`: wiring (`peerMaintenanceOf`, `adoptMaintCommand` with audit record on the standby).
- GUI: `peerQuiescePlan` in `lib.js`, "Quiesce the standby" and "Resume the standby" in `ops.js`.
- Docs: MAINTENANCE.md, API.md, HA-REPLICATION.md.
- Security review done; the two low findings (outcome unknown shown as refusal, no log when a non-standby is asked) were fixed.

## Testing Needed
- Unit tests pass (`go test ./internal/... ./cmd/... ./packaging/...`, `node --test internal/gui/lib_test.mjs`, `make lint`).
- Live on a real pair: from the active node's page quiesce the standby with 486 and see the peer "Quiesced" row; stop the active node and confirm nothing takes over; resume. Quiesce right after a switchover (while `ha.failover` is up). Try with the standby off (expect a clear refusal) and with an alarm such as `ha.peer.lost` (the standby refuses, reason shown).
