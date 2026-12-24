# Call detail records of calls that a takeover carries over

## Description

Every answered call that a takeover (switchover, planned stop, crash, power cut) carried to the other node of a pair ended without a call detail record, 911 calls included (539 records of 13 takeovers in the lab).

Causes:

1. What the record needs was stored in variables of the dialog at the answer. Kamailio copies those to the other node once, when the INVITE goes out, and never again.
2. The end of the call checked `$var(..) == $null`. A `$var` that is given null holds 0 in Kamailio, so the check never matched and a broken record with the identifier `0` went into the queue and was thrown away. The alarm rose by about one however many were lost, and named a flood.

Second fault: after each restart `osbc-api` told the standby its whole history again from the oldest record on, 200 records every 5 seconds. With 570,000 records the newest were about 4 hours late.

## Acceptance Criteria

- A call that is answered on one node and ends on the other has exactly one complete record, also after two takeovers and when both nodes write one.
- What the node did not have is named in the record as unknown and is never guessed.
- A partner of the release before breaks nothing, and what is lost then is documented.
- Every lost record is counted, and the alarm says how many and why.
- After a restart the newest records are on both nodes within seconds, and nothing is sent that is there.
- The mistake with null cannot come back unseen.

## Work Implemented

- Script: the table `cdrl` holds what a call that is up needs for its record, and is copied to the other node; an entry is made when the INVITE goes out and completed at the answer (`internal/render/cdr.go`). Without the entry the record is made from the dialog, with the unknown fields named. The end by the time limit is known by the dialog's own flag.
- Script: 28 checks of a `$var` against null corrected (records, topology hiding, preemption, i3 logging, forking, media, text). `internal/render/null_test.go` finds a new one in the sources.
- Records: field `unknown` (JSON, CSV, web interface); two copies of one record are folded into the one that knows the end best (`internal/cdr/fold.go`).
- History: the active node asks which records the standby lacks (`cdrlack`) and sends those (`cdrold`), newest first; records that end now go in a stream of their own (`internal/cdr/history.go`, `internal/replica/cdrpush.go`, `internal/cfgstore/replica.go`). A standby of the release before is told the newest 50,000.
- Counters `cdr_unmade` and `cdr_expired` beside `cdr_dropped`; the alarm `cdr.records.lost` gives a number for each reason.
- Documents: `docs/CDR.md`, `docs/HA-REPLICATION.md`, `docs/ALARMS.md`, `docs/API.md`.

## Testing Needed

Done: unit tests; seven tests with two running Kamailios (BYE of either side, an administrator, the time limit, there and back, the entry that did not arrive, a call that rang, a call that ends where it was made); the existing integration tests of the parts of the script that were touched; one run with 570,000 records (both stores in one process).

On the lab:

- A switchover, a planned stop, a crash and a power cut with 6000 calls that are up: as many records as calls, one for each identifier, `cdr_unmade` stays 0.
- Two takeovers, there and back, with calls that stay up.
- Memory and messages of `cdrl` at 6000 calls (`kamcmd htable.stats`, `kamcmd core.shmmem`): expected 4 to 10 MB and four messages a call.
- A restart of `osbc-api` with a long history: a call that ends next is on the standby within 10 seconds.
- A rolling upgrade from the release before, in the order of `docs/CDR.md`.
- Time servers: the clocks of both nodes agree (a difference is an error of the duration).

Known and not part of this change:

- After a takeover a call that a parallel rule, a list, a failover or an overflow moved to another trunk is held by the other node with the trunk of its INVITE; and the learned address of a trunk that is known by name only is not on the other node. Requests inside such a call can be refused or go to the wrong trunk.
- At `max_call_seconds` the SBC lets go of the call and sends no BYE to its two ends.
- What a node wrote in its last 5 seconds as the active node is told to the other node only when it is active again.
