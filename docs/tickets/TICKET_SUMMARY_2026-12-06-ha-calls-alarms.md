# M4.6b2: alarms for a copy of the calls that does not keep up

## Description
Kamailio copies the dialogs and call slots to the standby (M4.6b1). Nothing told an operator when the copy fell behind, or how many calls a failover had cost. The active node now tells the standby how many dialogs it holds, and the standby (and a node that takes over) compares.

## Acceptance Criteria
- The active node tells its count of dialogs every 10 s; a node that is not active, or whose count is not known, tells nothing; a failure raises no alarm of its own.
- The standby takes the count only as the standby, refuses a bad one in words the active node knows, and keeps it with its own time.
- `ha.calls.behind`: the standby holds clearly fewer dialogs than the active node for a minute; it ends when the gap closes.
- `ha.calls.lost`: a node that took over holds clearly fewer dialogs than the old active node had said; judged on a count published after the take-over; stays 15 minutes.
- A count that is old, unknown or never heard is not judged; an unknown role leaves the state as it is; both alarms end when replication is turned off.

## Work Implemented
- `internal/replica/calls.go` (`CallWatch`) and its tests (table of cases; mutation checks: the size of the gap, the minute, the age of the old word, the take-over's fresh count, the loss threshold).
- `internal/replica/sender.go`: `Calls`, `pushCalls`; `internal/cfgstore/replica.go`: op `calls`, `SetCallsAdopter`.
- `cmd/osbc-api/replication.go`: `ownDialogs`, `adoptCalls`, the watch and its ticker; `main.go`.
- Alarm catalogue and `docs/ALARMS.md`; `docs/HA-REPLICATION.md`, `docs/ROADMAP.md`.

- From the security review: the tell has a 10 s time limit; a take-over check that cannot be made in time is dropped; the lost alarm ends by its time whatever the role; an unknown role does not hold an alarm whose count went old; a word of the active node is used for one take-over; the count is bounded by what the helper can list (200000) and the standby's own count must be at most 75 s old.

## Testing Needed
- The live failover tests with media (M4.7) will show the alarms against a real take-over.
