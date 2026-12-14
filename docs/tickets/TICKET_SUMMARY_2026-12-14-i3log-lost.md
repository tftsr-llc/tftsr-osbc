# i3 logging: LostQuery and LostResponse events

## Description
The record of a call did not hold the LoST query that routed it, nor the answer. NENA-STA-010 i3 logging includes both.

## Acceptance Criteria
- Each query put to a LoST server gives a LostQuery and a LostResponse event, under the call's identifiers, naming the server.
- No answer, or one that cannot be carried, gives a response with a status.
- Routing does not wait for, or depend on, the record. No location reaches a log.
- Only the signalling service and the LoST sidecar can send to the logging service's port.

## Work Implemented
- `internal/lost` reports each query (`Config.Observe`); `internal/i3log/lostlog` makes the events.
- `osbc-lost` sends them over loopback when the configuration has `i3_logging`; `osbc-i3log` takes LoST events whole, and no other type that way.
- The port's firewall table admits `osbc-lost`.
- Unit tests, and a live test with the real sidecar.

## Testing Needed
- On the lab pair: an emergency call with a location, then check both events at a Logging Service (this also exercises the units' sandboxing).
