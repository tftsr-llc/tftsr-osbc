# Media-loss policy: an emergency call is never released because it went quiet

## Description
A silent 9-1-1 call (an answered call with no voice and no background noise) is interrogated by the call taker (TTY/TDD first; NENA-STA-020.2-2026) and released by the PSAP, not by the network. The media relay deleted a call's media session after one hour without packets, and the packaged default (60 s) is shorter still. The relay takes no timeout per call, so no timeout can be shorter for non-emergency calls without also applying to emergency calls.

## Acceptance Criteria
- The media relay's `timeout` and `silent-timeout` are never shorter than the longest call the SBC allows (`timers.max_call_seconds`, 12 h by default) plus five minutes, so a quiet call keeps its media session until a BYE or the cap on its length; a hard `final-timeout` (ring + 160 s + max call + five minutes) bounds the life of any session.
- The end of a confirmed dialog (the cap, a missing ACK, an end ordered by the dialog module; a BYE too, where the delete is repeated by the BYE handling, harmlessly) releases the media of an early-offer call; a call that route[ENDCALL] ended is marked and not deleted twice.
- A relay on another host keeps its own configuration; the policy and the open parts (an alarm on a silent emergency call, an optional inactivity release for non-emergency calls) are written down.

## Work Implemented
- `internal/render/rtpengine.go`: the two timeouts and `final-timeout` are rendered from `timers.ring_seconds` and `timers.max_call_seconds`; test with the default and the limits of the setting.
- `internal/render/kamailio.go`: `event_route[dialog:end]` releases an early-offer session that nothing released (marked by `media_end`); live test `TestTheEndOfADialogReleasesTheMediaOfAnEarlyOfferCall` with a mutation.
- Packaged `rtpengine.conf` and its template: comments explain the policy.
- `docs/EMERGENCY.md` (silent and open-line calls), `docs/CONFIG.md`, `docs/ROADMAP.md`.

## Testing Needed
- `go test ./...`, `make lint`, `make integration`.
- On a test SBC: place a call, send no RTP for longer than an hour, then send audio: it still flows.
