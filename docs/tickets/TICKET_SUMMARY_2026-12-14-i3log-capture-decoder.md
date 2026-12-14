# i3 logging slice 5a: mirrored SIP to a LogEvent

## Description

The i3 logging service will receive a HEP 3 copy of each SIP message of an emergency call from the signalling service over loopback. This slice is the pure part: one datagram to one `CallSignalingMessage` LogEvent.

## Acceptance Criteria

- A copy marked `i3|in|<callid URN>|<incident URN>` (or `out`) in the HEP correlation id gives the identifiers, direction, other element (source when incoming, destination when outgoing), time, SIP Call-ID and the message.
- An unmarked packet is told apart from a malformed one.
- The Call-ID is read from the headers only.
- Bytes that are not text are replaced, the message is not dropped.
- Errors hold no content.

## Work Implemented

`internal/i3log/capture` with unit and fuzz tests, `docs/I3-LOGGING.md`. Nothing calls it yet.

## Testing Needed

The service (slice 5b) and the signalling side (5c), with the real module's packets.
