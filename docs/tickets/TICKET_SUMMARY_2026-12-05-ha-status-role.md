# M4.5b3c-1: the HA status file carries the role and the term

## Description
Only the standby takes the active node's configuration, and the active node's offers carry its term. The management service learns both from the status file `osbc-ha` publishes, which until now held only the conditions.

## Acceptance Criteria
- The status file has the node's role (`active`, `standby`, `promoting`, `unknown`) and its term; a change of the role alone rewrites it at once.
- The reader (`ReadNode`) returns them with the conditions; a file without a role (an older service) reads as `unknown`, a role that is not one of the four is refused, and `ReadStatus` keeps working as before.
- The service gives its status file the node's state when it is made (`Assemble`).

## Work Implemented
- `StatusFile.State`, `NodeStatus`, `ReadNode`, the role names; tests in `status_read_test.go`.

## Testing Needed
- `go test -race ./internal/ha`.

## Security review fixes
- The status is written after the node has published this step's state (it was one step behind), `Stop` writes it again, and the end of the service writes role `unknown` (`StatusFile.Retire`).
- A role older than `MaxRoleAge` (20 s; the file is refreshed every 2 s) reads as `unknown`; `ReadNode(path, now, owner)` checks the file's and the folder's owner and that others cannot write, refuses a role without a term or with a term that could wrap, and takes only the exact keys, once each.
- The consumer re-reads the role just before it applies a pushed configuration (M4.5b3c-3).
