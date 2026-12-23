# HA: a fence that failed is tried again

## Description
A standby powers its silent peer off before it takes over. When that failed (for example because the peer's controller did not answer for a moment) and the site had chosen `on_fence_failure: hold`, it was tried once and then the standby waited for an operator, with no node taking calls. The owner decided on 2026-12-22 that it keeps trying. This replaces "a fence is tried once per loss of the peer" (ticket of 2026-12-04).

## Acceptance Criteria
- With `hold`, a fence that failed is tried again 30 seconds after the last try ended (40 on the node with the higher id, so that two standbys that do not hear each other do not go on trying in the same second), and the standby takes over once the peer is confirmed off. The identity of the peer is checked at every try, as before.
- A peer that is heard again is not powered off: the standby looks right before the order, at every try, and a repeated try listens for the dead time first (twice that on the higher id). So a network of this node that fails and comes back, which brings back the controller and the peer together, does not cost a healthy peer.
- With `on_fence_failure: promote`, a fence that was ended because the peer is heard does not count as a failed one: the role is not taken without a power off. The first try listens too when the gateway came back a moment ago.
- It is not tried again when the peer is heard, for a peer that was heard less than that time ago, without a gateway or within the dead time of its return, on a quiesced node, nor, until the peer is heard again, when the site made no choice or with `promote` (that node has taken over).
- `ha.fence.failed` and `ha.fence.hold` stay raised while it is tried again, and clear after the take-over. A cause that does not change is logged once.

## Work Implemented
- `internal/ha/node.go`: `fenceDue`, `fenceRetry`, `powerOffCheck`; `fence.go`, `redfish.go`, `proxmox.go`: each method asks after the identity and before the order. `cmd/osbc-api/replication.go`: a node that fences its peer still counts as the standby for changes of the shared configuration. Tests in `fence_retry_test.go`.
- `docs/CONFIG.md`, `docs/ALARMS.md`, the help of the setting and the alarm: what it does, and how to keep the standby from fencing while somebody works on the other node.

## Testing Needed
- `go test ./internal/ha`; the same on the lab pair with a controller that does not answer at first.
- Accepted by the owner: a peer under repair that is on and sends no heartbeats yet can be powered off. A standby that was quiesced before does not do it, nor one whose `osbc-ha` is stopped (a quiesce is refused once the peer is silent).
- Accepted: two standbys that cannot hear each other while both controllers can be reached can still power each other off, if their orders cross. The different waits and the different times they listen make it unlikely, not impossible.
- Run live on the lab before the look at the peer was added (2026-12-23): the controller could not be reached for 80 seconds; the standby held with its alarms, and took over 11 seconds after the controller was back. Run again with it on the same day: the same take-over, and with the paths coming back in the middle of a try the standby logged "the peer is heard again: it is not powered off" and the active node was not restarted.
