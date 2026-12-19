# SIPREC: rules that start a recording

## Description
Only the management API could start a recording. A trunk or routing rule should be able to have its calls recorded without anyone calling the API, without letting a SIP peer start or end a recording.

## Acceptance Criteria
- `record: true` on a trunk or a routing rule has every call it takes recorded from the answer; it needs the `siprec` section.
- Nothing a SIP peer sends can start or end a recording.
- A recording an administrator ends through the API is not started again; a recording no server took is retried (an emergency call for as long as it stands, other calls 6 times).
- A call that moves to another trunk stays marked.
- The recording client gains no new access to the signalling service beyond one read of one table.

## Work Implemented
- Config `record` (trunk, routing rule), validation.
- Script: `$var(rec)` per dispatch, `$dlg_var(rec)` upgrade-only, table `recq` written at dialog start and cleared at dialog end and local BYE; table exists only when something records.
- `osbc-dialog` answers `{"pending":true}` with the Call-IDs from `htable.dump recq` (usable Call-IDs only, capped).
- `Watcher` in `osbc-siprec` (every 2 s) starts the recordings through the existing service.

## Testing Needed
- Unit: watcher (once, admin end honoured, retries, forgetting), helper pending question, config, render pins.
- Live: an answered call on a recording trunk or rule is listed until it ends; nothing is listed when nothing records.
- Lab: a call to a recording server stub on sbc-1/sbc-2 (with the lab deployment).
