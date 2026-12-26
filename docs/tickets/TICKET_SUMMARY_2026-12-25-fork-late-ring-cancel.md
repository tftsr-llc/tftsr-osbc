# A branch of a parallel rule that rings as the call is answered is cancelled

## Description
With a parallel rule, a trunk that sent its first reply (no `100` before it) just as another trunk answered was sometimes sent no CANCEL, so its telephone went on ringing. `tm` of Kamailio 6.1.5 sends the 200 to the caller before it marks the other branches as cancelled. A provisional reply handled in between is discarded and not recorded, and the branch then counts as one that never answered: neither the CANCEL at the answer nor the one at the caller's ACK is sent. `TestAParallelRuleOfTrunksWithNames` failed this way in about 15 of 100 calls, with the same rate on the media relay images with and without transcoding.

## Acceptance Criteria
- A branch whose first reply arrives as the call is answered is sent a CANCEL.
- A configuration without a parallel rule is unchanged.
- Calls that are not forked, 911 included, are not delayed.

## Work Implemented
- `route[FORK_LATE_RING]`: a provisional reply of a branch that did not win, within about a second of the answer, waits 0.1 s before `tm` looks at it (at most 8 times in a call).
- `cfgutils` is loaded when a rule is parallel.
- Tests: `TestABranchThatFirstRingsAsTheCallIsAnsweredIsCancelled` (holds the worker of the answer, fails without the fix), `TestAForkLoadsTheModuleThatWaitsOnce`.
- The limits in `docs/CONFIG.md` are corrected.

## Testing Needed
- Full `make integration` and CI.
- Left open: a narrow window (the reply and the answer handled at the same instant) is closed by timing, not by proof; a fix inside `tm` (record a late provisional reply) would close it.

Superseded: the wait is removed, `tm` is patched instead ([ticket](TICKET_SUMMARY_2026-12-25-tm-late-provisional.md)).
