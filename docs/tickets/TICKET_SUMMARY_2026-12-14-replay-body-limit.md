# Configurable limit on the answer kept for retransmissions

## Description
A trunk's 200 sent again lost its media and parts when the body was over a fixed 8192 bytes. The owner decided on a per-trunk limit with a higher default, and that an answer over it is refused and counted.

## Acceptance Criteria
- By default an answer up to 32000 bytes is replayed with its media and parts.
- A trunk's `max_replay_body` (8192 to 32000) lowers the limit; a larger first answer is refused, the call ends on the ACK, and `replay_too_large` (or `replay_too_large_emergency`, which raises `emergency.refused`) is counted.
- A call that is up is not harmed by a large later answer.
- Nothing of the trunk's media addresses reaches the caller either way.

## Work Implemented
- `trunks[].max_replay_body` with validation.
- Refusal and counter in the reply route; the stored limit follows the call's trunk.
- docs/CONFIG.md and docs/EMERGENCY.md; unit and live tests.

## Testing Needed
- Full integration suite.
- On the lab pair: a call whose answer carries a large PIDF-LO, with the first 200 dropped.
