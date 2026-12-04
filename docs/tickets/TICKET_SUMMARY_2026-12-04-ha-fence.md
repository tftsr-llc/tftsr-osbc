# HA fencing (M4.4, the fencer)

## Description
Before the standby takes over it powers the old active node off through its BMC, and only a confirmed power-off counts (owner decision: BMC/IPMI fencing on both nodes; with no BMC or a failed fence the standby waits and alarms).

## Acceptance Criteria
- The fence is done only when the power status read back is exactly "Chassis Power is off"; a stuck node, an unreadable status, an error message or an odd answer is a failure, and the confirmation is bounded (ten reads).
- A power off that fails or whose answer is lost but whose status says off is a fence.
- The password is never on a command line; the credentials file must be a regular, non-empty, owner-only file owned by the service, not a link, not big; the BMC address and user are checked; nothing runs when any of this is wrong.
- The context ends the wait.

## Work Implemented
`internal/ha/fence.go` (`Fencer`, `FenceResult`) and `fence_test.go`, written first, with mutation checks (survivors are equivalent: the file checks overlap). The ROADMAP M4.4 line records what is done and what is open.

## Testing Needed
A live test against `ipmi_sim` (the OpenIPMI simulator) or real BMCs belongs with the service (M4.7); `ipmitool` must be in the image; the audit record of every fence is the service's. Security review: pending at the time of writing.

## Security review (round 1) and what was done
Found: a BMC that is not the peer's and reports off gave an instant false success (split brain): the BMC's system GUID is read first and must equal `ha.fence.system_guid`, a new required field of the `ha.fence` configuration (owner decision: pinned in the configuration); `ipmitool` was found through `PATH` (the default runner now looks in fixed directories for a root-owned program, runs it with a minimal environment); no cipher suite was pinned (cipher suites 0 and 1 give no authentication or integrity: `-C 17` is always passed); standard error was mixed into the status (a warning line would make every fence fail: only standard output is read, and it must be the one line); no time limit (10 s a command, 45 s in all, each tested alone); the credentials file could be swapped between the check and the read (it is opened once through its directory, checked as the open file and handed over as descriptor 3); a password ipmitool would cut short (white space, more than 20 bytes, two lines) is refused; the BMC login is an operator, not an administrator (`-L OPERATOR`: the BMC user must be an operator-only account); link-local and this node's own addresses are refused. Not done, noted: the GUID could also be advertised by the peer in its heartbeat (owner chose the pinned value alone).
