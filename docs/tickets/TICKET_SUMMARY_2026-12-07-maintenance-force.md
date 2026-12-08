# M4.8d: force the calls that are left of a quiesce

## Description

Decision 4 of [MAINTENANCE.md](../MAINTENANCE.md): an administrator ends the calls a quiesced SBC still has, emergency calls included. The owner decided that admin API tokens may do it too.

## Acceptance Criteria

- Admin only, with the typed confirmation `END ALL CALLS`, audited.
- Answered calls are hung up on both sides; ringing calls are cancelled.
- Refused unless the SBC is quiesced.

## Work Implemented

- `internal/maint/force.go`: ends each dialog by its state and goes round until the service has no call left; one run is limited to 45 s and says what is left; each call is named in the journal.
- The spool operation `force`, `POST /v1/maintenance/force`, `api maintenance force` in the CLI.
- Real-stack tests: an answered call (BYE to both sides) a ringing one (CANCEL, 487 to the caller), a ringing one after an UPDATE, and a force with no calls, through the helper's code.

## Testing Needed

- `make integration` (whole suite).
- On a single lab SBC: quiesce with calls up, then force; and the chain through systemd, which has not run on a host.
- Security review, fixed: force said done on the strength of command replies (a call answered during its CANCEL stayed up); ringing calls could not be cancelled after a PRACK or UPDATE; calls that ended by themselves were counted as failures; the listing outgrew what `kamcmd` reads at a few hundred calls; a resume by root did not stop a force; the journal did not name the calls.
- Second round, fixed: a From-tag the caller chose could keep a live call from being found, and force then said done. Calls are now looked up by Call-ID and the dialog's own numbers, and one that is not found is not taken to have ended.
- Third round: nothing of Medium or higher. Low, left: a second dialog with the same Call-ID whose answer SDP imitated the listing and guessed the other dialog's numbers could make that one look ended (the count of dialogs still catches an answered or ringing call); and very large answers on many dialogs with one Call-ID can make their lookup too long for `kamcmd`, which fails with an error.
- Open: beyond about a thousand calls force cannot list them (needs its own reader of the control socket; the reaper has the same limit). A taken-over management service can now end calls, not only refuse new ones.
- Not covered: calls the signalling service forgot at a restart have no dialog and are not ended; a force with thousands of calls (one run may not reach all).
