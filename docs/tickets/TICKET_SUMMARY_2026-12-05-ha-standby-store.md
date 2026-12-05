# M4.5b2: the standby's store takes the active node's configuration

## Description
The standby of an HA pair must not take configuration changes of the shared part (the active node owns them), must keep the node's own part editable, and
must take the active node's pushed version: staged first, applied only when told. This is the store side; the sender and the wiring follow (M4.5b3).

## Acceptance Criteria
- While the node is the standby, `SetCandidate`, `Import` (storing) and `Commit` refuse a configuration whose shared part is not the running (or staged) one, with the reason and where to change it; a change of the node's own part is accepted; dropping a candidate always is.
- An offer is accepted only while the node is the standby, only as a strict shared document with the digest given, only when it joins with the node's own part into a configuration that passes validation; it changes nothing that runs.
- An apply works only for the staged digest, uses the node's own part as it is at that moment, never overwrites a candidate of the node, leaves the version staged if the applier fails, and is harmless when repeated.
- The staged version survives a restart and its file is not swept; a node that becomes active drops it.

## Work Implemented
- `internal/cfgstore/replica.go` (`SetStandby`, the gate, `Stage`, `ApplyStaged`, `DropStaged`, `Staged`, `ReplicaHandler`), the gate calls and the staged state in `store.go`, `docs/HA-REPLICATION.md` (receive section), ROADMAP.

Security review fixes: `Rollback` is gated like a commit; an apply is refused on a node that is not the standby (a late apply after a failover); only the commit `ApplyStaged` makes may carry the staged shared part (an operator cannot commit it himself); a drop after an apply drops only the version applied (an offer that came meanwhile stays); the staged document is checked against its digest on load and on apply; the handler tells the peer only the node's own reasons (the host's words, paths and the applier's output stay in the standby's log).

## Testing Needed
- `go test -race ./internal/cfgstore` (`replica_test.go`); mutation runs of every check.
- The two-node live test (M4.7) after M4.5b3.
