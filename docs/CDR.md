# Call detail records (CDR)

One record for every call that reaches this SBC, answered or not: who called whom, when, from where, over which trunks, how it ended and why. The records are
kept on the SBC, can be searched and paged in the web interface ("Call history") and through the API, and can be exported as CSV.

Built 2026-12-22. **Not yet proven on a running Kamailio** (see "What the lab must prove").

## What is one record

Exactly one record for a call, made when the call ends (an answered call) or when its last final answer is given (a call that was refused, cancelled, failed,
or never answered). A call that is answered and then ends has one record, not two. A retransmission of the INVITE, a re-INVITE, an UPDATE and a request inside
a dialog are not calls and make none.

**Not recorded** (documented on purpose): a request the SBC drops without any answer. These are sources that are banned, INVITEs that fail the sanity checks
and are discarded, retransmissions that are absorbed, and everything a firewall stops before Kamailio. They are counted in the signalling counters and the
`invite.refused` alarm; a record for each would let a flood fill the store.

### Fields

| Field (JSON and CSV column) | Meaning |
|---|---|
| `id` | 24 hex characters, made from the Call-ID, the From tag and the CSeq of the INVITE. The key of the record. |
| `call_id` | The Call-ID header, cut to 128 characters, printable ASCII only. |
| `node` | `single`, `node1` or `node2`: the SBC that handled the call. `source_node` is set on a record that came from the other node of a pair. |
| `start_time` | UTC, whole seconds: when the INVITE was received. |
| `ring_time` | The first provisional answer other than 100 (180, 183). Absent when there was none. |
| `answer_time` | The 200 OK. Absent for a call that was not answered. |
| `end_time` | The BYE, or the final answer that refused the call. |
| `pdd_seconds` | Post-dial delay: from `start_time` to `ring_time`, or to `answer_time` when there was no ring. Absent for a call that was neither. |
| `duration_seconds` | Connected time: from `answer_time` to `end_time`; 0 when not answered. |
| `total_seconds` | From `start_time` to `end_time`. |
| `caller_number` | The user part of From. `caller_pai`: the user part of P-Asserted-Identity when there is one. |
| `called_number` | The user part of the Request-URI after the number rules and routing have changed it (what was sent to the trunk). `called_number_original`: as it was dialled. |
| `direction` | `inbound`, `outbound`, `internal` or `unknown` (below). |
| `ingress_trunk` | The trunk whose address the call came from (empty for a source that is not a configured trunk address). `egress_trunk`: the trunk the call was sent to (empty for a call refused before routing). |
| `src`, `src_transport` | Source address `ip:port` and `udp`, `tcp`, `tls`, `ws` or `wss`. `dst`, `dst_transport`: the address the INVITE was sent to (cut to 96 characters). |
| `status`, `reason` | The final SIP status (200 for an answered call) and its reason phrase, cut to 64 characters. |
| `answered` | Whether the call was answered. |
| `end_cause` | One of the closed set below. |
| `emergency`, `emergency_marker` | `emergency` is true when the call carries an emergency marker or was dialled to a configured emergency number. `emergency_marker` says which: `uri` (urn:service:sos), `number` (a configured emergency number), `resource-priority`, `priority` (the `Priority: emergency` header). The markers `uri`, `resource-priority` and `priority` are recorded only for a call the emergency class accepted (the source may mark, [EMERGENCY.md](EMERGENCY.md)); a call dialled to a configured number is `number` whether or not the class accepted it. |
| `recorded` | The call was recorded by SIPREC when it ended ([SIPREC.md](SIPREC.md)). |

Not captured: the audio codec (the SBC does not read the answer's SDP for a record), media statistics, the `To` tag. Times are whole seconds.

### Direction

- `inbound`: the source address of the INVITE is an address of a configured trunk (`host` as an address, or `sources`, or an alternate). A trunk named only by a
  host name, with no `sources`, is not recognised as a source: its calls are `outbound` or `internal`. Give such a trunk `sources` to have it classified.
- `internal`: not inbound, the source address is private (10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, ::1, fc00::/7, fe80::/10), and the trunk the call is sent
  to has a private address literal. A call that never reached a trunk is not internal.
- `outbound`: everything else that went to a trunk (a call from a user or PBX that goes out to a trunk).
- `unknown`: the source is not a trunk address and the call never reached a trunk (it was refused before it was routed: an untrusted source, no route). Neither side of it is known, so it is neither inbound nor outbound.

This is a choice made without the owner: see "Decisions to confirm".

### End causes

| `end_cause` | When |
|---|---|
| `caller_hangup` | An answered call ended by a BYE from the side that sent the INVITE. |
| `callee_hangup` | An answered call ended by a BYE from the called side. |
| `cancelled` | The caller cancelled before the call was answered (487). |
| `rejected` | The far side refused the call with a final answer other than those below (3xx to 6xx). |
| `busy` | 486 or 600. |
| `no_answer` | 408 or 480, or the call timed out while it rang. |
| `sbc_refused` | The SBC itself refused the call: untrusted source (403), no route (404), a limit (503), license, maintenance, a bad request, no media. The status says which. |
| `preempted` | An emergency call ended this call to make room ([EMERGENCY.md](EMERGENCY.md)). |
| `forced` | The SBC ended an answered call: its answer was refused, or an administrator ended it (maintenance force, dialog end). |
| `max_duration` | The call reached `max_call_seconds` and the SBC ended it. |
| `media_failed` | The media relay could not carry the call. |
| `error` | Anything else: the end could not be told. |

`forced` and `max_duration` are told apart by the length of the call (within 2 seconds of the limit); a call an administrator ends at that moment is
recorded as `max_duration`.

## How a record is made

1. The Kamailio script (`internal/render/cdr.go`) keeps what it knows of the INVITE with the dialog, and, when the call ends or is refused, writes **one value
   into one of 16 tables `cdrq0` to `cdrqf`** (the one the first character of the id names) under the record's id. A value is 24 words separated by single spaces; every word that holds text from the network (numbers, names,
   reason, URIs, Call-ID) is cut to a length in the script and **written in hexadecimal**, so nothing a caller sends can add a word, a line or a quote. The
   numbers in the value are the SBC's own (times, status, source port); the rest are words of the script and names from the configuration.
2. Once for a call: a table `cdrdone` is checked and set under a lock, so a call that ends in two places (a BYE and a dialog timeout) is recorded once.
3. A budget per second keeps a flood from filling the queue, in three classes that do not use each other's: 250 records a second for calls that were admitted (they
   have a dialog: answered, or refused, cancelled or failed after they reached a trunk); 25 a second for calls refused before their dialog to a source that is
   trusted; 10 a second for calls refused to sources that are not trusted. The budget of a class is looked at before the record is built, so a flood over it costs
   a read of a counter. What is over is dropped and counted (`cdr_dropped`; alarm `cdr.records.lost`). The queue is 16 tables so that one dump of the control socket fits one reply:
   the longest value is about 1.6 KB (the Call-ID is cut to 128 characters, the destination to 96, every other text to 64, and each is written in hexadecimal), and
   285 a second for the 120 seconds a value waits, over 16 tables, is 3.4 MB for a table, under half of the 16 MB a reply may hold (`binrpc_max_body_size` is 16384, in KB,
   as the ctl module documents it: 16 MB). Tests pin both with the real constants. The whole queue at the worst is about 58 MB of shared memory (a quarter of the
   default 256 MB; a test pins it), but only while `osbc-cdr` is down for the full 120 seconds at the full budget; a site with less than the default
   `shared_memory_mb` and more than a few dozen call ends a second should keep the default or more.
4. The service `osbc-cdr` (its own unprivileged user, no network, one directory) reads the 16 tables, one dump at a time, through the signalling service's control socket every second,
   checks every entry again as hostile input (`internal/cdr.ParseQueueValue`: closed sets, ranges, printable ASCII only, lengths), appends the record to its store,
   and only then removes the entry. An entry stays in the table for 120 seconds, so a service that restarts loses nothing; a store that cannot be written keeps
   the entries and says so (alarm `cdr.write.failing`). **A call is never held up by any of this**: the script only writes into memory.

Why not the syslog or a SIP trace: both lose records under load and cannot be told apart from other lines; the queue is acknowledged, checked and bounded.

## Storage

A directory of JSON lines (`/var/lib/osbc-cdr`, mode 0750, group `osbc-cdr`): the open file `current.jsonl` and closed files `cdr-<first>-<last>.jsonl` named by
the first and last end time they hold. Appending is crash safe: a torn last line is cut off when the store opens, and a line that is not a record is skipped
(and counted) when it is read. Files rotate at `file_mb` or after a day; the open file is closed when it is a day old even if no record comes, by the pruning that runs every 30 seconds in `osbc-cdr`, so what it holds is then under the retention.

Limits, in the `cdr` section of the configuration ([CONFIG.md](CONFIG.md)): `retention_days` (default 90), `max_total_mb` (default 512; the oldest closed files go
first, the open file never), `file_mb` (default 16), `fsync` (`batch`, the default: one fsync after each step of up to 2000 records; `always`: after each record;
`none`). `enabled: false` switches the records off (the script then has no CDR code at all).
At about 400 bytes a record the defaults hold roughly a million calls. **The disk is bounded by `max_total_mb`; a full disk never blocks a call**: the write
fails, the entries wait in memory for two minutes, and the alarm `cdr.write.failing` is raised.

### Personal data and retention

Numbers are personal data. The retention is a limit, not a promise: records older than `retention_days` are removed with their file, and the defaults are the owner's
to confirm. Viewers see numbers masked (all but the last four characters; a number of four digits or fewer, such as 911, is shown) and cannot search by number
(that would reveal the digits one by one). Export needs `cdr.export` and is an audit record (who, how many rows, which filters were used, not what was searched
for). The Call-ID is shown as it is. Records are not encrypted at rest: use the encrypted disk of the appliance.

## High availability

In a pair only the active node handles calls, so only its disk holds their records. A switchover must not leave the new active node with an empty page, so
**the active node tells its records to the standby over the existing replication channel** as a sealed (encrypted and authenticated) class, in batches of at
most 200 records or 128 KiB each 5-second step; the standby keeps them in a separate store (`/var/lib/osbc/cdr-peer`) marked `source_node`, never sends them
back, and every record is checked again as untrusted input. The page, the detail and the export read both stores and give each record once. The copy is pruned every hour by `osbc-api` with the limits of the configuration that is running at that time (the section switched off does not keep what was kept), and its open file is closed when it is a day old.
The record is made on the node that handled the call; the copy follows within seconds. What the failed node wrote after its last batch stays on its own disk
until it comes back. See [HA-REPLICATION.md](HA-REPLICATION.md).

Why this and not a merge on read or a shared disk: the standby cannot read the other node's disk, and a query across the nodes would fail exactly when the
active one is down, which is when the history is wanted. The channel exists, is authenticated, and the volume is small.

## API

All routes need a login or an API token. Times are RFC 3339 in UTC.

| Route | Permission | |
|---|---|---|
| `GET /v1/cdrs` | `cdr.read` (viewer, operator, admin) | a page of records, newest start first. Query: `from`, `to`, `number` (digits, `+`, `*`, `#`, at most 32, matched against the calling and called numbers, original and asserted), `match` (`substring`, the default, or `prefix`), `direction`, `end_cause`, `trunk` (either trunk), `emergency` (`true`, `false`), `result` (`answered`, `failed`), `call_id` (exact), `cursor`, `limit` (1 to 200, default 50). An unknown or repeated parameter is a 400. Answer: `records`, `next_cursor`, `peer` (the copy of the other node's records was read), `partial` (lines of a file that were not records were skipped), `masked`. |
| `GET /v1/cdrs/{id}` | `cdr.read` | one record; 404 when there is none. |
| `GET /v1/cdrs/export` | `cdr.export` (operator, admin) | the same filters, as CSV (RFC 4180, with a header row), newest first, at most 10000 rows; a longer history is taken out in ranges of time. A cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading apostrophe, so a spreadsheet never reads it as a formula. Audited. One export at a time per 2 seconds (429). Its audit record is never left out for a budget (the budget of audited exports belongs to the export of the configuration), and an export that cannot be recorded is refused (503 `audit_unavailable`). |

At most two reads of the records (a page, a record, an export) go on at once in the process, and each ends with its request or after 20 seconds: a third is answered 503 `busy` with `Retry-After`. A viewer gets the numbers masked and a 403 for the `number` filter. 404 `not_available` when the SBC keeps no records (the section switches them off). The cursor is
opaque; it holds the start time and the id of the last record, so a record that arrives while paging cannot make a page repeat or skip one.

## Alarms

`cdr.write.failing`, `cdr.records.lost` and `cdr.status.unknown`: [ALARMS.md](ALARMS.md#call-detail-records).

## Known limits (found in review)

- After a restart of `osbc-api` on the active node the replication starts from the oldest record again, and the standby, which remembers only the last 50000 ids,
  writes older ones a second time (its copy can double, and the size cap then removes the oldest). A fix would persist the sender's cursor, or start from the
  standby's newest end time. (The read of the sender stops early once it holds a batch, so the restart costs a read of one file, not of the whole store.)
- `osbc-cdr` holds the group of the signalling service for its control socket. The group also reads the private keys and the capture secret, and the socket does
  much more than the queue, so two cuts are made: the unit does not see the directories of those secrets (`InaccessiblePaths`, directories only), and the program asks
  the socket for `htable.dump` of a table of the queue and `htable.delete` of a name in one and for nothing else. The group is still held. A later hardening: split the service into a
  pump (holds the group, has no store and no network, and only moves entries from the socket to a socket of its own) and a writer (no group, reads that socket and
  writes the store).
- The records are budgeted at 250 a second for admitted calls (25 and 10 for refusals). A site that ends more than 250 calls a second for longer than a moment loses records over that (counted, with the alarm `cdr.records.lost`). Raising it needs more tables (`cdr.Shards`) or a larger `MaxReply`, and the test of the size of a dump says so.
- A search by Call-ID that finds nothing reads every file of both stores (an identifier has no time in it), within the limits of two reads at once and 20 seconds.
- The BYE that the SBC sends to a branch of a fork that lost has the Call-ID of the call. The script now knows it by the branch's To-tag (table `forkbye`) and
  neither frees the call's slot, ends its record, nor deletes its media. This is a change to the signalling script that is not CDR's; it is on the list of what the
  lab must prove.

## Decisions to confirm (the owner's)

1. The definition of `internal` (above), and that a trunk named only by host name is not matched as an ingress.
2. Retention 90 days and 512 MB as defaults.
3. A viewer sees masked numbers and cannot search by number; export is for operators and administrators.
4. A request that is dropped with no answer makes no record.
5. Times in whole seconds; no codec.
6. The record of a call that is cut off by the failure of a node mid-call is made by the node that takes over (the dialog is replicated) only if the pair
   replicates its dialogs; otherwise it is lost.

## What the lab must prove

Kamailio is not installed where this was built, so the generated script was only checked as text (`internal/render/cdr_test.go`: the hooks, every `sl_send_reply`
passes the refusal record, nothing from the network reaches the value except as hexadecimal). On the lab:

- `kamailio -c` accepts the script. The transformations used, `{s.encode.hexa}`, `{s.select,N,|}`, `{s.int}`, `{s.substr}`, `$T_reply_code`, `$(T_rpl($rr){s.substr,0,64})`, `$shtinc()`, `$dlg(from_tag)`, and a `route()` from `event_route[dialog:failed]`, have not been run.
- A call refused during maintenance (quiesce) has its record with the status that was sent (`$var(cdr_c) = "" + $var(mcode);`), not the text of the variable's name.
- A fork with a branch that loses: the winner has one record, with its real duration, and its slot and media are not touched when the loser's BYE goes out (`forkbye` guard in `event_route[tm:local-request]`).
- A refusal flood from a trusted source (an INVITE the SBC refuses before its dialog, in numbers over 10 a second) is counted in `cdr_dropped` and leaves the admitted calls' records alone; `route[CDR_OVER]` reads `cdrrate` without an error when the entry is not there yet.
- One record, and one only, for each of: answered then caller BYE; answered then callee BYE; a 486 from the trunk; a 503 from the trunk; a CANCEL while ringing; an untrusted source (403); no route (404); an emergency call by each marker; a call ended by `dlg.end_dlg`; a call that reaches `max_call_seconds`; a recorded call.
- `htable.dump cdrq0` to `cdrqf` show the entries (the 16 tables fill evenly) and `osbc-cdr` empties them; killing `osbc-cdr` for a minute loses nothing; a full disk raises `cdr.write.failing` and calls still work.
- A switchover on a pair: the history on the new active node is complete up to the last batch.
- The export opens in a spreadsheet with no formula running; `Accept: text/plain` from the web interface works.
