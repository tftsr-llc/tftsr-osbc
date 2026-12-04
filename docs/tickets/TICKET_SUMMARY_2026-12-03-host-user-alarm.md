# `auth.users.changed` for changes made on the host

## Description

`osbc-api user create|reset|delete` on the host runs only while the service is stopped, so the service never saw those changes and raised no `auth.users.changed` alarm: a user could be added with no alarm. The service now reads the audit log once when it first checks alarms and raises the alarm for each host change made within the hold.

## Acceptance Criteria

- A host `create`, `reset` or `delete` that went through that no earlier run has said (after the alarms are sent the service writes `auth.host_users.checked` into the audit log; without one, since the previous start) is an `auth.users.changed` alarm naming the action, the host actor, the user, the role and the time of the record; the hold runs from when the service first says it.
- A change that failed, a `list`, a record of another source and a change from before the previous start raise nothing; a log with no earlier start gives the changes within the hold.
- The log is read once in the background; a log that does not verify raises `auth.users.unchecked` and is read again after five minutes; more than 31 changes are counted in one more alarm.

## Work Implemented

- `internal/audit`: `Walk` (verify the log and visit every record).
- `internal/api/authalarm.go`: `scanHostChanges` (background, keyed on the `service.start` records), `auth.users.unchecked`; `internal/alarm`: the new catalogue entry.
- Docs: ALARMS.md.

## Testing Needed

- `go test -race ./...`, `make lint`.
- On a host: stop `osbc-api`, run `osbc-api user create -name x -role viewer`, start the service: `show alarms` lists `auth.users.changed` for it.

## Security review

Round 1 found: a time window that missed changes after a long stop or a clock step (now by sequence: changes since the previous start), a log that does not verify being silent and re-read every 30 s (an alarm and a five-minute retry), the scan blocking the other alarms (background), future-dated records raising again at every start (gone with the sequence rule), changes lost over the cap (counted), a doc that contradicted itself. Known and documented: a host change whose audit append fails after the store changed leaves no record.

Round 2: a run that died right after writing its start lost the changes made before it (now the `auth.host_users.checked` mark in the audit log, at least once and never lost), the count of a first run was wrong, a pruned log brought back the time window (the first records gone: all changes count), alarms still in their hold were evicted to make room (now counted in one alarm), an unchecked alarm was cleared and raised again at each restart (seeded), and a panic in the read cannot stick the scan.

Round 3 (all fixed): a host change with the same words as an earlier alarm (made, deleted, made again; or one acknowledged in an earlier run) was absorbed (each host change has its own key, the sequence number); the hold ran from the start of a long read (now from when the changes are noted); the "more" count was lost at a restart and `seed` could give an expired alarm a second hold (seed runs once and reads the count back); the count after a mark could be invented; a panic in the read left the `unchecked` alarm for good; a log that never verifies was read every five minutes (the wait doubles up to 40 minutes). Not tested: the clock used for the hold after a very long read (a one-line change), and the retry's growth over time.
