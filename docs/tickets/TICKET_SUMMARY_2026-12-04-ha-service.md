# HA service core (M4): the heartbeats and the decision loop as one running thing

## Description
`ha.Service` runs one node of the pair: it starts the node (releases the addresses), runs the heartbeats on both paths and the decision loop every tick, and gives the addresses up at stop. `StatusFile` publishes the alarm conditions as a file that the management service will read (as it does the signalling status), so the HA service, a user of its own, needs no write access to the alarm state. Not yet in this change: the gateway probe, the program (`cmd/osbc-ha`), the unit file and image, and the reading of the status file by the management service.

## Acceptance Criteria
- A node that cannot release its addresses at start does not run; a service that is not set up (no node, runner or log, a tick outside 10 ms to 10 s) is refused; a heartbeat runner that stops ends the service with its error.
- Two services over loopback sockets (two paths, real trackers): one becomes active and the other stays a standby; when the active one stops, it releases its addresses at once, and the standby fences it and takes over with a higher term, with the failover and peer-lost alarms; a failed fence keeps it a standby with the hold and failed alarms.
- A planned stop of the ACTIVE node is a graceful hand-over (owner, 2026-12-04): it releases the addresses, then the heartbeats (on a context of their own) go on for a tick and two intervals saying it is a standby that handed over, and the peer takes over with no fence and no power-off. A crash is still fenced. A stop of a standby is immediate and says nothing of a hand-over. An active node that cannot release stays active and says so (its peer will fence it).
- A repeating error is logged when new and then once a minute; a step that works clears it.
- The status file is replaced whole (never half written), readable by others, with an empty list as `[]`.

## Work Implemented
`internal/ha/service.go` (`Service`, `rateLog`, `StatusFile`), `Node.Stop` in `node.go`, and `service_test.go` / `node_test.go` (tests first, mutation checks with no survivors).

## Testing Needed
Security review. The live two-node failover tests (M4.7) need the rest of the service.

## Security review (round 1) and what was done
Found and fixed: `Run` could read the runner result twice and wait 5 s, returning a false error on a clean stop; a step could run after the cancel and publish a false `ha.gateway.lost` (a stopping node now does not probe, decide or fence, and a step cut short is not logged as an error); a planned stop of the active node made its peer fence (power off) it: replaced by the graceful hand-over above (owner decision), with the heartbeats on their own context so the hand-over is heard; the cause of a failed fence was never logged (one sanitised line for each loss of the peer); log lines could be several lines or repeat when two errors alternate (one line, once a minute for each distinct error, at most 16 kept); the status file was not synced, was rewritten on every tick and its directory was unchecked (fsync, written when it changes and refreshed every 10 s, `Check` refuses a directory that is not a real directory of the service closed to group and others, no clock needed). Noted for the next slices: the unit needs `TimeoutStopSec` of at least 75 s and `KillMode=control-group`; the management service must treat an old or unreadable status file as "HA status unknown", not "no conditions".

## Security review (round 2) and what was done
No blocker (no moment with two holders, none with two active). Fixed: a node that restarts at once after a hand-over could wipe the news before its peer acted and the pair would be two standbys (the stopped node now waits, at most a tick and the dead time, until its peer says it is active with a higher term); a stop that landed during a successful fence went on to promote (nothing is taken on a cancelled step); a second `Start` of one node and a second `Stop` ending the hand-over (refused / kept); the status file's refresh stalled when the clock stepped back (compared as read, written as UTC). Noted for the unit: `TimeoutStopSec` from the worst case (an in-flight fence 45 s, the stop 10 s, the linger up to a tick and the dead time, 5 s) so a SIGKILL never lands in the middle of a release; `StatusFile.Check` must be called by the program. Owner note: a planned stop releases the addresses even when the peer cannot take over (silent, not settled or no gateway), and then that node is fenced after the dead time if the peer never takes over.
