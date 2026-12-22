# HA settings: the active node keeps the role until the standby holds the change

## Description

A commit on the active node that changed the `ha` section restarted `osbc-ha` inside the apply. A restart of the active node hands the role over, and the new configuration is offered to the standby only after the apply. The standby therefore took the role with the old shared configuration, became its owner, and could send it back over the operator's change.

## Acceptance Criteria

- An apply never restarts a running `osbc-ha`.
- The active node keeps the role until the standby has acknowledged the running configuration, with no commit being applied or waiting for its confirmation.
- The hand-over follows the rules of an operator's switchover.
- A lone active node does not give up the role for a change it can take later.
- Settings that wait too long raise an alarm.
- A peer that does not take the role is not offered it again and again.
- A change of the heartbeat timing cannot make one node take the other for dead.

## Work Implemented

- `internal/cfgstore/ha_apply.go`: the applier writes the runtime file and enables the service; the restart is gone.
- `internal/ha/settings.go`: the service watches its file, decides when it may start again, and ends with `ErrSettingsChanged` (exit status 75; the unit has `RestartForceExitStatus` and `SuccessExitStatus`). New request `settings <sum>` on the control socket. The relay, the control socket and the probe now end with the decision loop, not only with the signal to stop.
- `internal/replica/sender.go`: tells the HA service once the standby holds what runs. `cfgstore.Store.Settled` says that no change is under way.
- `Store.WhileSettled` holds commits back while the role moves. Commits and rollbacks with too big a step of the heartbeat timing are refused (`config.HA.TimingStep`). A configuration that waits for its confirmation is not offered to the standby.
- Alarm `ha.settings.pending` (major, after 5 minutes).
- Docs: `HA-REPLICATION.md`, `ALARMS.md`, `ROADMAP.md`.

## Testing Needed

- Unit tests: the watch in each role, the control request, the sender's order and retries, the store's `Settled`, the applier, the unit file.
- Live, on the lab pair: commit a change of the heartbeat on the active node; the standby starts again, the role moves once, and both nodes run the new configuration.

## Security review

First round: six findings, all fixed with a test each: endless hand-overs to a peer that cannot take the addresses, "done" answered before the file was read, a lone active node that restarted into no active node, heartbeat timing that differs between the nodes (partly older than this change), a commit between the word and the hand-over, and logging under the lock the heartbeats use.

Second round: eight findings, all fixed with a test each: two small steps of the timing that were one big one for a node still on the first, a role handed to a standby about to restart, new heartbeat addresses that were never taken, a commit accepted while the role was unknown, a hold shorter than a slow release, a "done" that outlived its settings, an alarm that blamed the wrong node, and commits held for a socket that did not answer.

Third round: five findings, all fixed with a test each: a wait for the standby's restart that could last for ever, a node that restarted deaf on new heartbeat addresses and would have fenced its healthy peer, an acknowledgement kept after an apply whose answer was lost, a release with no limit during a hand-over, and an alarm that did not name the way out.

Fourth round: two blocking findings, fixed with a test each: a waiting change of the heartbeat addresses was taken as soon as the peer was not heard for a moment, and the alarm offered a restart where it would have led to a fence of the healthy peer.

Check of the fourth round: the code holds. Two alarm texts could have led an operator to a pair with no active node (a restart after a hand-over that failed, and with a peer whose BMC is dead too); both are corrected, with a test.

## Known limits

- A waiting change of the addresses of both heartbeat paths is still taken when the process of a node starts for another reason (a crash, a reboot), and that node can then fence a healthy peer. It is the same on `main`, at once. Closed for commits and rollbacks by the follow-up: `TICKET_SUMMARY_2026-12-22-ha-both-paths.md`.
- New addresses of the HA link: change them on the standby first. Changed on the active node first, the pair needs `systemctl restart osbc-ha` by hand (the second path stays up, so the peers still hear each other).
- A manual stop, an operator's switchover or a failover in the seconds between a commit and its acknowledgement still gives the role to a node with the earlier configuration.
- After a restart by hand while the peer is away, a peer that comes back with a timing more than one step apart can be taken for dead, or take this node for dead.
- With the peer gone for good, new settings need `systemctl restart osbc-ha`.
