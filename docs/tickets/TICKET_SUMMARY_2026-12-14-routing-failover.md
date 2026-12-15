# Several destinations per routing rule

## Description
A routing rule named one trunk, so a call failed when that trunk could not take it. A rule now names up to four trunks, tried in order.
This is the second slice of the roadmap's ordered routing item.

## Acceptance Criteria
- A destination that cannot be sent to (call limit, call rate, no verified certificate, no address up) is passed over before anything is sent.
- A destination that does not answer, or answers one of the rule's `failover_on` replies, and has not rung, hands the call to the next one.
- A call that rang, or was cancelled, is not moved.
- An emergency call preempts at a full destination where it can, else moves on.
- Destinations that could not share the call's media session are refused by validation.
- Configurations without a multi-destination rule render byte-identical to before.

## Work Implemented
- `internal/config/routing.go`: `to` takes 1 to 4 trunks; `failover_on`.
- `internal/render/routing_failover.go`: `route[NEXT_TRUNK]`, `route[DISPATCH_ALT]`; `route[ROUTE_MOVE]` in the failure route and the preemption gate.
- The end of the LoST overflow move is shared with the new move.
- Counters `route_skipped`, `route_failover`, `route_failover_unavailable`; the emergency one raises `emergency.refused`.
- Docs: `docs/CONFIG.md`, `docs/MONITORING.md`.
- Tests: validation, render, alarm counter, live (`internal/render/routing_failover_integration_test.go`) with a mutation check.

## Testing Needed
- Full integration suite on the build host.
- Known limits: a destination that answers only `100 Trying` is not moved on from; a first destination that cannot be sent to at all fails the call.
- Not covered live: TLS or SRTP destinations, several listeners, IPv6, destinations with `alternates`, a list with `lost` configured.
