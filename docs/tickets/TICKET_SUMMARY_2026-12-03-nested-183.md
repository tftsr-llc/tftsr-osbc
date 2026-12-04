# Nested multipart SDP in a 183, and the REFER decision

## Description
The nested-multipart SDP was live-tested in an INVITE, its 200, a re-INVITE and an UPDATE. An early answer (a 183 with the SDP in a multipart) was not. The owner also decided that REFER stays refused.

## Acceptance Criteria
- A 183 whose SDP is in a multipart (alt, related, mixed-alt) reaches the caller with the SDP anchored on the relay and every other byte and the Content-Type kept.
- ROADMAP records that REFER stays refused.

## Work Implemented
- `test/siprobe/main.go`: `nested-p183-SHAPE` scenarios. `internal/render/kamailio_integration_test.go`: `TestNestedMultipartSDPInA183IsAnchoredAndTheRestOfTheBodyKept` (passes on the existing code, no change to the SBC was needed).
- `docs/ROADMAP.md`: REFER decision.

## Testing Needed
- `make integration`; no change to shipped code, so the security review is of the probe only.
