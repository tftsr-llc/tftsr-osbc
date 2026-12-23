# HA: a fence that failed is tried again

## Description
A standby powers its silent peer off before it takes over. When that failed (for example because the peer's controller did not answer for a moment) and the site had chosen `on_fence_failure: hold`, it was tried once and then the standby waited for an operator, with no node taking calls. The owner decided on 2026-12-22 that it keeps trying. This replaces "a fence is tried once per loss of the peer" (ticket of 2026-12-04).

## Acceptance Criteria
- With `hold`, a fence that failed is tried again 30 seconds after the last try ended (40 on the node with the higher id, so that two standbys that do not hear each other do not go on trying in the same second), and the standby takes over once the peer is confirmed off. The identity of the peer is checked at every try, as before.
- It is not tried again when the peer is heard, for a peer that was heard less than that time ago, without a gateway, on a quiesced node, when the site made no choice, or with `promote` (that node has taken over).
- `ha.fence.failed` and `ha.fence.hold` stay raised while it is tried again, and clear after the take-over. A cause that does not change is logged once.

## Work Implemented
- `internal/ha/node.go`: `fenceDue`, `fenceRetry`; tests in `fence_retry_test.go`.
- `docs/CONFIG.md`, `docs/ALARMS.md`, the help of the setting and the alarm: what it does, and to quiesce the standby before working on the other node.

## Testing Needed
- `go test ./internal/ha`; the same on the lab pair with a controller that does not answer at first.
- Accepted by the owner: a peer under repair that is on and sends no heartbeats yet can be powered off. A quiesced standby does not do it.
- Accepted: two standbys that do not hear each other can still power each other off if their orders go out within about a second of each other. The different waits make it unlikely, not impossible.
