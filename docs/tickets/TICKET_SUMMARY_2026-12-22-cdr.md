# Call detail records (CDR) and call history

## Description

The owner asked for a call detail record of every call that reaches the SBC, with date and time, numbers, direction, end cause and more, shown as call
history in the web interface. There were no records before. Design and operation: [CDR.md](../CDR.md).

## Acceptance Criteria

- One record for every call, answered, refused, cancelled or failed, emergency or not, from a trunk or an internal source; none for a request that is dropped
  with no answer (documented).
- Fields: start, ring, answer and end times, post-dial delay, connected and total seconds, Call-ID, calling number and asserted identity, called number
  after manipulation and as dialled, direction, ingress and egress trunk, source and destination with transport, final status and reason, end cause from a
  closed set, emergency flag and marker, recorded flag, node.
- Nothing from the network can inject into the script, the queue, the store or a CSV cell; every field is bounded.
- Stored on disk, rotating, crash safe, bounded by age and size (new `cdr` section with schema, docs and prefill); a full disk never blocks a call; alarms
  `cdr.write.failing`, `cdr.records.lost`, `cdr.status.unknown`.
- A pair does not lose its history at a switchover.
- API: list with filters and a stable cursor, one record, CSV export; new permissions `cdr.read` and `cdr.export`; export audited; OpenAPI and route tests.
- GUI page "Call history" with filter bar, table, paging, detail, export, auto-refresh, an empty state, and the standby notice.

## Work Implemented

- `internal/cdr`: record, hostile-input parser of the queue value, JSONL store (rotation, retention, size cap, torn-tail repair, dedupe, cursor paging, merge of
  two stores), filters, masking, CSV writer with formula protection, the drain loop and status file, the service `Run`, replication helpers.
- `internal/render/cdr.go` and hooks in `kamailio.go`: the script that queues one record per call (answered, failed, cancelled, every `sl_send_reply`, the
  SBC's own BYE), rate budgets, direction and emergency markers; `osbc-cdr.json` for the service.
- `cmd/osbc-cdr` and `packaging/sbc/osbc-cdr.service` (own user, no network), image, tmpfiles, apply helper group, appliance check.
- `internal/api/cdr.go`, `internal/api/cdralarm.go`, `internal/auth` permissions, alarm catalogue, `cmd/osbc-api` wiring.
- HA: sealed replication op `cdr` (`internal/replica`, `internal/cfgstore`, `cmd/osbc-api/replication.go`), a peer store on the standby.
- GUI: `cdr.js`, helpers and tests in `lib.js` and `lib_test.mjs`, search entries.
- Security review fixes: the fork loser's BYE ends nothing of the winner's call; maintenance refusals are recorded with their status; three budget classes looked at
  before the record is built; the Call-ID, the destination and the reason are capped so the queue fits one control reply; the `unknown` direction; at most two
  reads of the records at once with a deadline (503 `busy`), newest-first lookup, one-pass export, early stop of the replication read; scans do not follow links
  or open pipes; a torn tail that cannot be cut is rotated; hourly pruning of the peer copy and closing of a stale open file; the export of records is never left
  out of the audit log and is refused when it cannot be recorded; the service asks the control socket for two commands only and does not see the secrets' directories.
- The queue is 16 tables (`cdrq0` to `cdrqf`, by the id) drained one at a time, so the budgets are 250 / 25 / 10 a second with every dump under half of a reply.
- Second review: the fork loser's BYE is marked in `FORK_LOSER` (both reply paths); budgets derived from `shared_memory_mb` (and 60 s life below 128 MB); a class for maintenance refusals; refusals after routing keep their trunk; a record of an unknown kind is skipped by the receiver and not the whole batch; `Since` tells a record once; one place kept for a lookup and one heavy read for each login.
- Docs: `CDR.md`, `API.md`, `ALARMS.md`, `CONFIG.md`, `GUI.md`, `HA-REPLICATION.md`, `ROADMAP.md`, `PARITY-MATRIX.md`.

## Testing Needed

Done here (no Kamailio is installed on the build host): Go unit tests for every package, static tests of the rendered script (hooks, every refusal passes the
record, nothing untrusted reaches the queue value unencoded, the scenarios answered, rejected, cancelled, caller BYE, callee BYE, emergency by marker),
API role/RBAC/audit/CSV tests, packaging tests, GUI helper tests.

**On the lab, before release** (see "What the lab must prove" in CDR.md):

- `kamailio -c`; the transformations and pseudo-variables not run yet (`s.encode.hexa`, `s.select` with `|`, `s.int`, `$T_reply_code`, `$T_rpl($rr)`, `$shtinc`, `$dlg(from_tag)`, `route()` in `dialog:failed`).
- One record for each scenario: answered and caller BYE, callee BYE, 486, 503, CANCEL while ringing, untrusted source, no route, each emergency marker,
  `dlg.end_dlg`, `max_call_seconds`, a recorded call.
- A restart of `osbc-cdr` loses nothing; a full disk raises `cdr.write.failing` and calls go on; a switchover keeps the history; the export opens with no
  formula; the GUI page works in a browser (it was not run in one).
- Owner decisions: the definition of `internal`, retention defaults, masking policy for viewers, no record for silently dropped requests.
