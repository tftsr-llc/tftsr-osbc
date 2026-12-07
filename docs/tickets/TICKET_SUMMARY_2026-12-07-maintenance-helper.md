# M4.8b: the maintenance helper

## Description

The host side of quiesce and resume ([MAINTENANCE.md](../MAINTENANCE.md)): a root helper that does it, and what an operator will be shown of it. The API and CLI that ask the helper come next.

## Acceptance Criteria

- A quiesce is saved, takes effect in the running service and is confirmed by reading it back; a stopped service takes it up at its start.
- A node of a pair cannot be quiesced, and a quiesced SBC cannot be made one.
- The writer of the state and the repair before a start take turns.
- `drained` is never said on a count of the calls from before the quiesce, nor while the relay carries media.
- A quiesce reported as failed does not come into force later; a resume reaches the running service whatever else fails.

## Work Implemented

- `internal/deploy`: `SetMaintenance`, `ReadMaintenance`, the two locks.
- `internal/applyspool`: the `quiesce` and `resume` operations.
- `internal/maint`, `cmd/osbc-maint`, `osbc-maint.service` and `.path`, tmpfiles, image.
- `internal/cfgstore`: an apply that makes a quiesced SBC a node of a pair is refused.
- `internal/sigstatus`: the status carries the code the running service answers with.
- Owner, 2026-12-07: administrators only; refused on both nodes of a pair for now; critical alarm (the last two parts of that are in the next slice).

## Testing Needed

- `make integration` (whole suite).
- The unit has not run under systemd: its sandbox (the control socket through the group `kamailio`, the writable paths) is only checked as text.
- Security review (no way found for the management service to gain more than quiesce and resume). Fixed: `drained` after a restart of the signalling service while audio still flows (now needs the local relay idle); a resume that did not reach the running service when saving failed, and no resume without the management service (`osbc-maint resume`); a failed quiesce that stayed saved; a start limit shorter than the worst case; `quiescing` shown when the service could not say; the order the count rests on is now held by a test; `PrivateNetwork=yes`.
- Second round, on the fixes, all fixed except the last: the first rule for a remote relay did not prevent a false `drained` and is replaced by saying the limit (a reboot of this host does not cut audio on another one); a resume on the host could be undone by a quiesce still running (it now waits for it); the unit's limit did not cover two requests; a resume that could not be saved was recorded as done; the resume on the host now refuses anyone but root. Left: a quiesce that fails while the signalling service is starting may leave that instance quiesced, which the status shows as `not-in-effect`.
- Third round: nothing of Medium or higher. Low, left: "two requests in one start" is an expectation, not a cap; three slow ones could reach the unit's limit in the middle of a quiesce (the command added next sends one at a time).
- The full `make integration` run passed.
- Left: an apply that would put back a pair's configuration is refused while quiesced (the host's network is still reverted by its own timer); the pair check reads the saved state (adding a pair restarts the signalling service, which reads it).
- For the next slice: the management service's unit needs the new spool among its writable paths.
