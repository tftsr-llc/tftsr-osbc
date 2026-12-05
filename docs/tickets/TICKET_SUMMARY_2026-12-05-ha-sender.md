# Ticket summary: replication of the configuration, the sender and the receiver (M4.5b3c-3)

## Description
The active node of an HA pair must hand the shared part of its running configuration to the standby, and the standby must take it only from its pair, only while it is the standby. The pieces under it (split of the configuration, transport, standby store, local sockets, relay, status role) are separate changes; this one connects them in `osbc-api`.

## Acceptance Criteria
- The active node (fresh status, role active, a pair configured) offers the shared part and then says apply; the role is read again between the two.
- Nothing is pushed when the node is standby, promoting, unknown, has no fresh status or no pair; a change of the node's own part is not pushed.
- A refusal is the alarm `ha.replica.refused` with the standby's reason; a standby that cannot be reached for a minute is `ha.replica.behind`; both clear on success. Retries back off from 5 s to 1 min.
- The standby's store takes offers only while the fresh status of `osbc-ha` (owner checked) says standby; a staged version is dropped when the node becomes active.
- Replication stays off when the HA user is unknown, root, the unmapped user or the service's own user.

## Work Implemented
- `internal/replica` (sender, state box); `cmd/osbc-api/replication.go` (role from `ha.ReadNode`, standby gate, drop of a staged version, receiver socket loop, wiring); flags `-ha-user`, `-ha-sync-socket`, `-replica-socket`; `Deps.Replica` raising and clearing the two alarms; catalogue and `docs/ALARMS.md`; HA-REPLICATION limits corrected (no term in offers).

## Testing Needed
- Unit tests (done): sender rules, back-off, alarms, role/gate/uid rules, alarm sync. Mutation checks on the sender and the gate.
- Full `make integration`, then a live two-node run (M4.7): push a trunk change on the active node and see the standby hold it; refuse by making the standby the active node; pull the link and see `ha.replica.behind`.
- Still open: the TCP 7912 firewall rule on the HA link only.

## Security review (done) and what is left
- Fixed: a failure to reach the peer was reported as a refusal (the relay now marks `peer:` and `unreachable:`, and host text stays in the log); the sender offers again every 5 min; a new change is not held back by the back-off of an old one; the uid trusted for the role is the one checked at start; replica alarms are always managed (an old one ends when replication is off); the receiver no longer removes a socket by path.
- Left as follow-ups: audit events for configuration applied by replication (and starting replication after the audit hook); an alarm when a node in a pair has replication switched off; `LocalServer` waiting for a running handler at shutdown; holding the sender's state through a short "unknown" role.

## Re-review fixes
- A repeated offer of what the standby already runs (the sender makes sure every 5 min) is answered without staging or applying (`Store.Stage`, `ApplyStaged`): no apply, no new version, no refusal for a candidate of the node's own.
- A refusal is told from a passing condition by the exact beginnings of the texts of the relay, the sync server and the store, not by a word inside the reason; the alarm for an unreachable standby says it "could not be made sure of".
