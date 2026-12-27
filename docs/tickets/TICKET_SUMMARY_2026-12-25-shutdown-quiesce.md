# Shutdown and reboot wait for the calls

## Description

A requested OS shutdown or reboot cut live calls: the console's `restart` and `poweroff`, the power button and the hypervisor's shutdown stopped the services at once (an active node of a pair waited 10 seconds for the standby to have the media).

## Acceptance Criteria

- A requested shutdown or reboot quiesces first. A forced power off is out of scope.
- Single SBC: new calls, 911 included, are refused with 503; in-dialog requests go on; it waits for the calls, 15 minutes at most (setting), and a forced command skips the wait.
- HA pair: new calls go to the peer and no call is cut that can be kept.

## Work Implemented

- `internal/shutdown`: the wait. `osbc-maint shutdown-wait|shutdown-force|shutdown-abort`.
- `osbc-quiesce.service`: its stop is the wait; ordered so that signalling, relay, HA, session database, network, logins and the console stay. Session scopes drop-in, `JobTimeoutSec=7200` on the shutdown targets, `osbc-ha` ordered after Kamailio, RTPEngine and Valkey, `osbc-console@` and `osbc-sigstatus` startable during a shutdown.
- Console: `restart`/`poweroff` wait with progress; `anyway` is the forced form.
- Setting `timers.shutdown_wait_seconds` (60 to 3600, default 900).
- `restart cancel`/`poweroff cancel`; `maintenance resume` ends the refusal too. `osbc-shutdown-tidy.timer` takes calls again after a killed wait or a shutdown that did not come.
- The console socket and unit, the status timer and the maintenance helper are not queued to stop when a shutdown is (`DefaultDependencies=no`).
- Audit record `console.shutdown` for a shutdown asked from outside.
- Pair: the hand-over moves the addresses, and the calls with them, so there is nothing to wait for on the node afterwards. The wait is for the standby to have the media; the node serves meanwhile.
- Docs: MAINTENANCE.md, HA-REPLICATION.md, CONFIG.md, CONSOLE.md.

## Sessions without a call record (owner decision 2026-12-26)

The wait no longer waits for every relay port to be free: one leftover session made it wait the whole limit with no call up. It now waits while a session without a dialog had a packet in the last 2 minutes (or anything about it is unknown) and goes on when all are silent. A silent held call with no record ends then (accepted). On a pair the same holds before a hand-over.

## Testing Needed

Nothing was run on a real systemd. Before this is relied on, on an image or the lab VMs:

- Boot: no ordering cycle (`systemd-analyze verify`, journal); `osbc-quiesce.service` is active.
- Single SBC with a call up: `poweroff`, the power button, the hypervisor's shutdown: 503 for a new call, BYE and re-INVITE work, audio goes on, the machine goes down after the BYE.
- `poweroff anyway` from a second login during a wait asked from the hypervisor (the console unit must start while the shutdown is queued).
- Logins during a wait asked from outside: an SSH and a local login that were there stay, a new SSH and a new local login can be made (no `/run/nologin`, `pam_systemd` with a queued shutdown), and progress shows on the system console.
- During such a wait: `restart anyway` from a new login (the socket starts the unit), `maintenance resume`, a quiesce or end of a call from the web interface, and the status timer goes on publishing.
- `poweroff cancel` and `systemctl kill` of a console wait: calls are taken again (the second within 3 minutes).
- Pair: reboot the active node with calls up; audio goes on.
- Package upgrade of a running SBC: the unit is started and no wait happens.

No web interface progress: it shows the alarm `maintenance.quiesced`; during a wait asked from outside its call count may be up to 30 s old.

The security review of the first commit asked for changes (H1, H2, M1, M3, M4 and the low findings); they are made. Logins during the wait (M2) can only be shown on a real system.

- Lab: restart the signalling service with a call up, then `poweroff`: it waits while audio flows and goes down about 2 minutes after the audio stops; with a relay that does not answer it waits to the limit.
