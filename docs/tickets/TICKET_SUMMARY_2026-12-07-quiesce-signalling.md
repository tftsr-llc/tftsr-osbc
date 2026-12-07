# M4.8a: quiesce, the signalling behaviour

## Description

First slice of maintenance drain ([MAINTENANCE.md](../MAINTENANCE.md)): a quiesced SBC refuses new calls and OPTIONS with a chosen SIP answer while the calls that are up go on.

## Acceptance Criteria

- While quiesced, OPTIONS and every new call, emergency calls included, get the chosen answer (default 503 with `Retry-After`), and nothing reaches the trunk.
- A call that is up is not affected.
- Resume restores normal service without a restart.
- A quiesce survives a restart of the signalling service, a configuration apply and a rollback of one.
- Only 480, 486, 488, 500, 502, 503 and 504 can be written.

## Work Implemented

- `internal/render`: `route[MAINT]`, the `maint` table, `MaintenanceTable`; the database module is now loaded with or without routes.
- `internal/deploy`: a file that is created once and then left alone, for the state.
- Unit tests and three live tests (`maintenance_integration_test.go`, probe scenario `quiesce-hold`).
- No operator command yet: see "Not built yet" in MAINTENANCE.md.

## Testing Needed

- `make integration` (whole suite).
- Security review (first round, on the first commit), fixed in the second: (High) a damaged state file stopped the signalling service from starting, now repaired before each start and at each apply; (Medium) a retransmission of a call admitted before the quiesce was refused, reproduced live, fixed and covered by a live test; (Low) refused emergency calls were counted as admitted and refusals had no counter; (Low) a state file that was a link stopped every apply, its mode and owner were not put back, and recreating it restarted the service.
- Second round, on the fixes (no Critical or High), fixed in the third commit: the repair no longer writes a good state again; the refusal inside the slot lock cannot fall through; a directory at the path is moved aside; an apply that replaces a damaged state says so. Carried to the next slice: the writer of the state shares a lock with the repair.
- Third round (Low), fixed: an INVITE caught by a resume inside the slot lock was dropped without a reply; it now gets 503 with `Retry-After: 1`. Low and left for the next slice: a damaged file replaced on top of a state written a moment later (needs the shared lock; the outcome would be that calls are taken).
- Left as it is: OPTIONS shows the quiesce to anyone (OPTIONS was already answered to anyone).
- The repair before the start has not run under systemd (the unit text and the code are tested, and the image builds).
- **A crash seen in one integration run of this change, explained and not caused by it:** a DMQ worker of a node of the test pair aborted (`pthread_mutex_lock` assertion). It is a fault of Kamailio's DMQ wake-up on the aarch64 package, present on `main` before this change, reproduced there and fixed in #137 ([ticket](TICKET_SUMMARY_2026-12-07-dmq-worker-crash.md)). The test rig now keeps the core of a crash in `.logs/cores/`.
