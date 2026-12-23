# HA: a stop takes the virtual addresses off, and the live 911 scenarios

## Description

A stop of `osbc-ha` on the active node is a hand-over: it takes the virtual addresses off and tells its peer. The unit had `KillMode=control-group`, so systemd sent the signal of the stop to the `ip` command too. When that command was ended by it, the addresses stayed on and the node went silent, and its peer had to power it off. Seen in the lab journal in 1 of 5 stops of a node.

The live 911 scenarios of `docs/EMERGENCY.md` were run for the first time.

## Acceptance Criteria

- The signal of a stop reaches the service alone.
- One release that fails does not decide the stop.
- A stop still ends in its time, and a node that cannot release stays active and says so.
- The scenarios (a) to (f) pass on the lab pair, each limit with a control.

## Work Implemented

- `packaging/sbc/osbc-ha.service`: `KillMode=mixed`.
- `ha.Node.Stop` tries the release up to 5 times within the time it is given (10 s).
- A stop that comes just after a hand-over goes on saying it, so the peer takes the role without a fence.
- `docs/EMERGENCY.md`: the results of the live run and what it does not cover.

## Testing Needed

- Unit tests: a stop whose first releases fail, one whose time is over, the unit file.
- Live: stop and start the active node several times; the role moves each time, no address stays on, nobody is fenced. **Done on 2026-12-22:** 10 stops, 10 clean hand-overs, no release error in the journal, no node restarted. That run was before the change for a stop just after a hand-over, which was then run live twice on the same day: a switchover and a stop right after it, the peer active in under a second each time, no fence.

## Security review

Approved. Fixed after it: a stop just after a hand-over wiped the news of it (older than this change), a release that worked on a later try left no trace in the log, and two statements in `docs/EMERGENCY.md` on which trunks are probed. Known: a stop during a fence lets the fence finish.
