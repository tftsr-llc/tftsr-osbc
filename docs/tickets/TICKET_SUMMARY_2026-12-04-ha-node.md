# HA node controller (M4 service core)

## Description
The decision loop of one node of the pair: it reads the heartbeat tracker and the gateway, asks the arbiter what to do, and does it: takes or releases the virtual addresses, fences the silent peer first, and raises the `ha.*` alarms. It is not yet a running service (no heartbeat sockets, no config, no unit file).

## Acceptance Criteria
- A node releases the addresses at start and is a standby; if it cannot release them it does not start.
- Nothing is done before the dead time has passed; the higher id waits twice as long for a peer it never heard.
- A silent peer is fenced before the take-over; a failed or missing fence holds (alarm) or promotes as the site chose; an unset policy holds; a fence is tried once per loss of the peer.
- The term of a take-over is one above the highest seen; an active node gives way to an active peer of a higher term (alarm on both); a failed release is retried.
- Hand-over on gateway loss, the take-back by the last active node, and the hold-down after a change of role follow the owner's decisions.
- The heartbeat state (role, term, gateway, ready, handed over) is readable from other goroutines while a fence runs.

## Work Implemented
`internal/ha/node.go` (`Node`, `Start`, `Step`, `State`) and `node_test.go` (written first; mutation checks, no survivors that matter).

## Testing Needed
Security review; the wiring (heartbeat runner, key and epoch files, config, systemd unit, gateway probe) and live failover tests (M4.7) come in later slices.

## Security review (round 1) and what was done
Found and fixed: a release still pending after a take-over stripped the addresses from the active node (a take now clears it; the retry runs only for a node that is not active); a peer that came back during the fence was judged by the view from before it (the peer is read again after the fence); the node did not say it was promoting while it fenced (it does, and is not ready); the hand-over flag never ended when an active peer of a higher term was seen (it does now); a voluntary hand-over whose release fails stays active until it succeeds, and a node that gave way in a split brain whose release fails raises the new alarm `ha.release.failed`; a failed announcement and an address that went missing were never repaired (retried each step, and the addresses are compared with the role every 10 s: an active node takes a missing one, a standby lets go of one it holds); the fence ran on the context of the step (it has its own limits now); the time is read after the gateway probe; an alarm that cannot be updated is returned as an error. Open, noted: a failed fence is tried once for each loss of the peer (owner's hold policy), the clock must be the process clock with its monotonic reading.

## Security review (round 2) and what was done
Found and fixed: `Held` is all-or-nothing, so a standby that held part of the set (a rollback or release that failed half way) was never cleaned up and the peer could take an address still on this node (new `Holder.Present` counts the addresses: an active node takes the set when not all is on, a standby releases when any is on, and a take that fails on a standby is followed by a release); a voluntary hand-over whose release fails half way removed and re-added addresses every step with no alarm (the whole set is taken back at once, the hand-over is tried again after 10 s, and `ha.release.failed` is raised while it fails); a flapping peer was fenced at every flap (a peer seen for less than the dead time between two silences is the same loss); the failover alarm text of a take-back after a hand-over is its own. Not done, noted: a `Present` query that keeps failing turns the repair off with only a returned error (the caller must log it, rate-limited).
