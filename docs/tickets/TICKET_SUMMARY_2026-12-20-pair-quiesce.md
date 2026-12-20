# Quiesce the standby of an HA pair (M4.8f, owner decision 6)

## Description
Until now a node of a pair could not be quiesced at all. For maintenance the standby must be quiescable (refuse new calls, then be upgraded) without taking over, and without the active node ever being drained (decision 5).

## Acceptance Criteria
- The helper quiesces a node of a pair only when the HA service's fresh status, written by the HA user, says it is the standby; the active node and any unknown, stale, promoting or unverifiable state are refused with the reason.
- A quiesced standby does not take over and fences nobody, whatever its peer does; it says it is not ready, so a switchover is not handed to it.
- The critical alarm `ha.standby.quiesced` stands while it is quiesced and clears on resume.
- A quiesce record that cannot be believed never keeps a node from taking over.

## Work Implemented
- `internal/maint`: `Helper.HAOwner`, the standby-only rule (`standbyOnly`); `cmd/osbc-maint` wires the HA user.
- `internal/ha`: `Input.Quiesced` (arbiter rule), `Node.Quiesced`, readiness off while quiesced, the alarm, `QuiesceRecord` (strict reader), wired in `Assemble`; alarm catalogue and ALARMS.md.
- Docs: MAINTENANCE.md (M4.8f), ROADMAP.md.

## Testing Needed
- Unit tests (run). 
- Live on a real pair: quiesce the standby, stop the active node, confirm nothing takes over and the alarm stands; resume and confirm the standby takes over after the next failure. Not possible on the lab pair until HA is set up there.
