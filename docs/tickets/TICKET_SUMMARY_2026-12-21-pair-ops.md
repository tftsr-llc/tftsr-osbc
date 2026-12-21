# Pair operations from either node

## Description
Maintenance > Pair switchover failed on the standby ("this node is not the active node of the pair"). The UI is one interface for the pair, so the actions must work from either node.

## Acceptance Criteria
- POST /v1/ha/switchover on the standby makes the active node hand the role to it, with the active node's preconditions and plain-word refusals.
- Peer request is authenticated, replay-safe and rate limited; audited with caller and forwarding.
- Quiesce refusal on the active node offers the action; Maintenance and Recordings pages say which node they act on and where calls are.
- The GUI reports the outcome from /v1/overview.

## Work Implemented
Relay request type `osbc-ha/switchover-request/v1` answered by osbc-ha on the active node; Control.Forward on the standby; API audit notes; GUI plan/progress helpers; docs.

## Testing Needed
Two-node lab: switchover from the standby and from the active node; refusal with a quiesced or not-ready standby; Recordings page on a standby.
