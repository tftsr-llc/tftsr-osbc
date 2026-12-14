# i3 logging: Route events

## Description
The logging service had no record of where an emergency call was sent. NENA-STA-010 i3 logging includes a Route event with the recipient URI and the cause.

## Acceptance Criteria
- An emergency or test call gets one Route event for each trunk address it is sent to, naming the URI sent and the address.
- The cause tells a location-routed call, the default trunk, a plain route and a failover apart.
- A call that is not an emergency or test call gets none. Retransmissions add none.

## Work Implemented
- The signalling script marks each first send to an address (`route[I3_ROUTE]`).
- The logging service turns the mark into a Route event (`internal/i3log/capture`).
- Unit tests for the decoder; live tests for location, default-trunk, failover and non-emergency calls.

## Testing Needed
- On the lab pair, place an emergency call with a location and one without, and check the Route events at a Logging Service.
