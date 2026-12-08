# One live call per Call-ID

## Description
The media relay knows a call by its Call-ID alone; admission refused only a reuse of Call-ID **and** From-tag. A new call under a live call's Call-ID, using as From-tag the far side's tag of that call, was accepted: it redirected the live call's audio, and its refusal removed the call's media. It needs the live call's Call-ID and far-side tag. Reproduced against a real SBC.

## Acceptance Criteria
- A second initial INVITE with the Call-ID of a live call is answered 482, whatever its From-tag.
- The live call's media is neither changed nor removed.
- A retransmission of the admitted INVITE is still absorbed.

## Work Implemented
- The call slot is keyed on the Call-ID alone.
- Live test, which failed before.

**Decided by the owner (2026-12-08):** one call per Call-ID. A device that reuses a live Call-ID for another call is refused, **an emergency call included**. A call that comes back through the SBC with the same Call-ID (a PBX that forwards keeping it) is refused too.

## Security review
The change is sound: no refused, retransmitted, cancelled or redirected request frees a slot it does not own. On a pair the new rule is in force once **both** nodes run this release.

## Testing Needed
- On the lab: transfers and forwards through the PBXs in use (no 482).
- Open: after a restart of the signalling service the slots are gone while media goes on, so the reuse is possible again until those calls end.
