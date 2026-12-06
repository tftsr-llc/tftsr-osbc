# Ticket summary: a healed network must not swap the roles of the pair

## Description
In the lab (the pair on sbc-1 and sbc-2) both nodes were cut off from each other and from the gateway for 20 s, then healed. The standby got its gateway back before the active node's first heartbeat, took the silence for a dead peer and took the role (term 5); the active node, which had not failed, gave way. The owner's rule is that the last active node stays active.

## Acceptance Criteria
- A standby whose gateway came back less than the dead time ago does not take over, whatever the fence policy.
- After the dead time with the peer still silent and the gateway reachable, it takes over as before.
- A standby that never lost its gateway takes over at once, as before.

## Work Implemented
- `internal/ha/arbiter.go`: `Input.GatewayRecent` and the wait; `internal/ha/node.go`: the time the gateway came back and the input.
- Tests first: a node-level test of the sequence and two arbiter table rows.
- ROADMAP note.

## Testing Needed
- `go test ./internal/ha`; `make integration`.
- Live: repeat the lab's isolation of both nodes (`test/lab`) with the new image: the roles must stay.

## Review findings and what was done
- A flapping gateway could hold a takeover for ever: the wait is now made once for each loss of the peer, and only when the peer went silent after the gateway was lost (a peer silent before it is not explained by the outage). Tests first (`TestAFlappingGatewayHoldsATakeoverForOneDeadTimeOnly`, `TestAPeerThatWasSilentBeforeTheGatewayWentIsNotWaitedFor`).
- A peer confirmed powered off for this loss is not waited for (`TestAConfirmedFenceIsNotHeldBackByTheGatewayComingBack`).
- The wait is logged once (`Logf`).
- Known limit: the wait is a fixed dead time from the gateway's return. If the HA paths heal more than a dead time after the gateway, the standby still takes the role; requiring a fresh heartbeat first would be stronger and is a design choice for the owner.

## Second review
- The wait was judged before the silence was looked at in the same step, so a gateway back in the step of the first silence got no wait; and one wait for each loss of the peer skipped a second outage soon after the first. Now the wait is judged after the peer is looked at, and once for each silence (a new one needs the peer to have been heard in between). Both were reproduced as tests first.
