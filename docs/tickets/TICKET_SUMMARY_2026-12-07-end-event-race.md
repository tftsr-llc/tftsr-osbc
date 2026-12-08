# Calls the SBC ends are released even when Kamailio skips the end event

## Description
Kamailio 6.1.5 (`dlg_bye_all`) sends both BYEs and only then reads the dialog state to decide whether to run `event_route[dialog:end]`. If a BYE was already answered, the event never runs. Seen as call slots left after a force of 1500 calls (a few calls per run, about one run in seven). It affects every hang-up the SBC makes itself: force, maximum call length, missing ACK. Left behind: the call slot until it expires, and the media session until the reaper takes it. Kamailio comes from the official RPMs, so it is fixed in the configuration, not patched.

## Acceptance Criteria
- A call the SBC ends releases its slot and media session even if the end event does nothing, for early and late offer.
- The 1500-call force leaves no slot behind.

## Work Implemented
- `event_route[tm:local-request]`: on a BYE the SBC makes, the slot and the media session under its From tag are released.
- Live test with the end event disabled (early and late offer): failed before, passes after.
- The 1500-call test checks call slots again (14 runs, all clean).

## Testing Needed
- Load test with the other capacity work.

## Security review
No defect introduced. The review suggested keeping the slot until the BYE is answered: not taken, because `dlg_bye_all` already runs the end event as soon as the BYEs are sent, so the slot is freed at the same moment as before. A separate matter found in existing code is handled on its own. The call-cap and no-ACK timers make their BYEs the same way and are not tested separately with the end event disabled.
