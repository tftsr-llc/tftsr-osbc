# List and force thousands of calls

## Description
The target is 6000 or more concurrent calls. The product listed calls with `kamcmd`, which reads 128 KB of a reply (about a thousand calls). Beyond that the reaper did nothing, the status had no call count and a force failed. A force of 1500 calls also exhausted the signalling service's shared memory: BYEs were dropped while the command answered `ok`.

## Acceptance Criteria
- The dialogs are listed whole at far more than 6000 calls.
- A force ends every call of a large set and does not report success otherwise.
- Replies from the control socket are read with fixed bounds and refused when malformed.

## Work Implemented
- New `internal/binrpc`: client for Kamailio's control socket (16 MB reply bound, depth bound, fuzzed).
- Status publisher, reaper input and force use it; the text parser is removed.
- Force ends at most 200 calls a second, sends another BYE after 10 s, and works 60 s per run (was 45 s).
- After review: each call is asked for by Call-ID and From-tag (many calls under one Call-ID cost the square of their number); an unusual Call-ID stops only the reaper listing, not a force.
- Security review: nothing significant; open for the load test: the 10 s resend can overlap a BYE still being retransmitted.
- Live test: 1500 calls listed (where `kamcmd` cannot) and forced, both sides hung up.

## Testing Needed
- Load test at 6000 or more calls with media on target hardware.
- On a lab SBC: status call count, reaper and a force.

## Found while testing, fixed next
Kamailio `dlg_bye_all` skips `event_route[dialog:end]` when a BYE reply is processed before it reads the dialog state (confirmed by logging: the event never ran for the calls that kept a slot). Affects force and timer hang-ups; present on main. The 1500-call test does not check call slots until the patch is in.
