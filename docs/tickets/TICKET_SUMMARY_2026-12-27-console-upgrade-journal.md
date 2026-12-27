# Upgrade events of console and terminal runs go to the journal

## Description
An upgrade or way back run from the console left no record of why it failed. The audit log held only `console.upgrade.apply.usb` with `it did not succeed`; the cause, the versions and the rollback were lost when the SSH session closed. Only `upgrade-forced*` events were written to the journal, although `docs/UPGRADE.md` says every event is. `upgrade status` said nothing about a console upgrade, and a failed restart repeated "the services did not restart".

## Acceptance Criteria
- Every event of `osbc-upgrade` is one clean line in the system journal, whoever started the run.
- No second copy where the output already is the journal (recovery and repair units).
- A journal that takes nothing is said once, is not tried again in that run, and does not stop the run.
- `upgrade status` shows the last upgrade events to an admin only, like `show logs`.
- The reason of a failed restart is said once.

## Work Implemented
- `cmd/osbc-upgrade`: every audit event is written to `/dev/log`, unless stdout is the journal stream (`JOURNAL_STREAM`).
- `upgrade status`: shows the last 20 journal lines of `osbc-upgrade` and `osbc-upgrade-rescue`, written by root only; printed only for a role that may use `show logs`.
- The restart error of `systemctl` no longer repeats the words of the step that wraps it.
- `docs/UPGRADE.md` updated.

## Testing Needed
- On an SBC (not done): console upgrade that fails and rolls back, then `upgrade status` after a new login.
- On an SBC (not done): web upgrade, then `show logs upgrade` shows the events once.
- On an SBC (not done): `upgrade recover` at boot shows no doubled lines.
- Integration and live tests were not run.
