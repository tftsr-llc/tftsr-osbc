# Call detail records (CDR)

One record for every call that reaches this SBC, answered or not: who called whom, when, from where, over which trunks, how it ended and why. The records are
kept on the SBC, can be searched and paged in the web interface ("Call history") and through the API, and can be exported as CSV.

Built 2026-12-22. The records of calls that a takeover carries to the other node are proven with two running Kamailios (`internal/render/cdr_pair_integration_test.go`, 2026-12-24); what is still to be shown on the lab is under "What the lab must prove".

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
| `node` | `single`, `node1` or `node2`: the SBC on which the call ended (after a takeover this is not the one that answered it). `source_node` is set on a record that came from the other node of a pair. |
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
| `src`, `src_transport` | Source address `ip:port` and `udp`, `tcp`, `tls`, `ws` or `wss`. `dst`, `dst_transport`: the address the INVITE was sent to (cut to 96 characters); for a trunk with a host name it is the address the call was sent to, the one before a move of the name included ([CONFIG.md](CONFIG.md), Host names). |
| `status`, `reason` | The final SIP status (200 for an answered call) and its reason phrase, cut to 64 characters. |
| `answered` | Whether the call was answered. |
| `end_cause` | One of the closed set below. |
| `emergency`, `emergency_marker` | `emergency` is true when the call carries an emergency marker or was dialled to a configured emergency number. `emergency_marker` says which: `uri` (urn:service:sos), `number` (a configured emergency number), `resource-priority`, `priority` (the `Priority: emergency` header). The markers `uri`, `resource-priority` and `priority` are recorded only for a call the emergency class accepted (the source may mark, [EMERGENCY.md](EMERGENCY.md)); a call dialled to a configured number is `number` whether or not the class accepted it. |
| `recorded` | The call was marked to be recorded by SIPREC when it was answered ([SIPREC.md](SIPREC.md)). |
| `unknown` | The fields of this record whose value the SBC that wrote it did not have, of `ring_time`, `answer_time`, `duration_seconds`, `egress_trunk`, `dst`, `recorded`, `status` and `end_time`. They are empty or zero in the record, and that is not their value. Absent when everything is known, which is every call that ends on the node that answered it. In the CSV: the last column, the names with a space between them. In the web interface: "not known". See "What a takeover can lose". |

Not captured, on any node: the audio codec (the SBC does not read the answer's SDP for a record), media statistics and quality, the `To` tag. Times are whole seconds.

### Direction

- `inbound`: the source address of the INVITE is an address of a configured trunk (`host` as an address, or `sources`, or an alternate). A trunk named only by a
  host name, with no `sources`, is not recognised as a source: its calls are `outbound` or `internal`. Give such a trunk `sources` to have it classified.
- `internal`: not inbound, the source address is private (10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, ::1, fc00::/7, fe80::/10), and the trunk the call is sent
  to has a private address literal. A call that never reached a trunk is not internal.
- `outbound`: everything else that went to a trunk (a call from a user or PBX that goes out to a trunk).
- `unknown`: the source is not a trunk address and the call was refused before it was routed to a trunk (an untrusted source, no route). A call refused after routing (the license cap, a limit on the trunk) knows its trunk and is `outbound` or `internal`, with the egress trunk. Neither side of it is known, so it is neither inbound nor outbound.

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
| `preempted` | Only in records of earlier releases: the call was ended to make room for an emergency call. No call is ended for another now. |
| `forced` | The SBC ended an answered call: its answer was refused, or an administrator ended it (maintenance force, dialog end). |
| `max_duration` | Only in records of earlier releases: the call reached `max_call_seconds`. No call is ended by its age now. |
| `media_failed` | The media relay could not carry the call. |
| `error` | Anything else: the end could not be told. With `end_time` in `unknown`, no node saw the end of the call (it rang at a takeover). |

`forced` and `max_duration` are told apart by the BYEs the SBC sent for the cap, by the length of the call (within 2 seconds of the limit), or by the timer of the call that fired; a call an administrator ends at that moment is
recorded as `max_duration`.

## How a record is made

1. The Kamailio script (`internal/render/cdr.go`) keeps what it knows of the INVITE with the dialog, and, when the call ends or is refused, writes **one value
   into one of 16 tables `cdrq0` to `cdrqf`** (the one the first character of the id names) under the record's id. A value is 24 words separated by single spaces; every word that holds text from the network (numbers, names,
   reason, URIs, Call-ID) is cut to a length in the script and **written in hexadecimal**, so nothing a caller sends can add a word, a line or a quote. The
   numbers in the value are the SBC's own (times, status, source port); the rest are words of the script and names from the configuration.
   What the record of an answered call needs is settled when the call is answered. It is kept in one entry of the table `cdrl`, under a digest of the Call-ID, until the call
   ends; on a pair the table is copied to the other node (DMQ), and an entry is there from the moment the INVITE goes out. It is not kept in the variables of the dialog alone, because
   Kamailio copies those once, when the INVITE goes out, and never again. See "High availability".
2. Once for a call: a table `cdrdone` is checked and set under a lock, so a call that ends in two places (a BYE and a dialog timeout) is recorded once.
3. A budget per second keeps a flood from filling the queue, in four classes that do not use each other's, at most: 250 records a second for calls that were
   admitted (they have a dialog: answered, or refused, cancelled or failed after they reached a trunk); 25 a second for calls refused before their dialog to a source
   that is trusted; 50 a second for calls refused while the SBC is quiesced (maintenance), from a source that is trusted; 10 a second for calls refused to sources
   that are not trusted. **The budgets are derived from `shared_memory_mb` when the script is made**, because the queue and the table of the calls that have a
   record live there: at the worst (every value at its longest, the whole budget used, for the life of a value) the two are a quarter of it, and a memory of 1 GB
   or more has the whole of the four budgets. At the default 256 MB they are about 194, 19, 7 and 38 a second (258 in all); at 128 MB, 97, 9, 3 and 19; at the
   smallest permitted, 64 MB, 87, 8, 3 and 17 (115 in all) and a value waits 60 seconds in the queue and not 120 (below 128 MB). A call is never refused for want of
   a record. The budget of a class is looked at before the record is built, so a flood over it costs a read of a counter. What is over is dropped and counted
   (`cdr_dropped`; alarm `cdr.records.lost`), except an INVITE sent again of a refusal that has its record already, which is not a loss. The queue is 16 tables so
   that one dump of the control socket fits one reply: the longest value is about 1.6 KB (the Call-ID is cut to 128 characters, the destination to 96, every other text
   to 64, and each is written in hexadecimal), and at the whole budget (335 a second) for 120 seconds, over 16 tables, a table is 4 MB, under half of the 16 MB a reply
   may hold (`binrpc_max_body_size` is 16384 KB, as the ctl module documents it: 16 MB, what the client takes). Tests pin all of this with the real constants.
4. The service `osbc-cdr` (its own unprivileged user, no network, one directory) reads the 16 tables, one dump at a time, through the signalling service's control socket every second,
   checks every entry again as hostile input (`internal/cdr.ParseQueueValue`: closed sets, ranges, printable ASCII only, lengths), appends the record to its store,
   and only then removes the entry. An entry stays in the table for 120 seconds (60 below 128 MB of shared memory), so a service that restarts loses nothing; a store that cannot be written keeps
   the entries and says so (alarm `cdr.write.failing`). **A call is never held up by any of this**: the script only writes into memory.

### If a record is lost

Every lost record is counted, and `cdr.records.lost` says how many and why ([ALARMS.md](ALARMS.md#call-detail-records)). The counters of the signalling service: `cdr_dropped` (over the
budget), `cdr_unmade` (a call ended here and nothing about it was on this node) and `cdr_expired` (the entry waited in the queue as long as it may). `osbc-cdr` counts the entries that were not records
(`bad` in its status). The record of a call that is refused before it has a dialog has an identifier of a kind of its own (the source and the Request-URI are in it too): a copy of the INVITE of a call that stands, sent by somebody else, is a record of its own and does not take the place of the call's. An identifier that is not one is stopped in the script and counted as `cdr_unmade`: it never reaches the queue.

Why not the syslog or a SIP trace: both lose records under load and cannot be told apart from other lines; the queue is acknowledged, checked and bounded.

## Storage

A directory of JSON lines (`/var/lib/osbc-cdr`, mode 0750, group `osbc-cdr`): the open file `current.jsonl` and closed files `cdr-<first>-<last>.jsonl` named by
the first and last end time they hold. Appending is crash safe: a torn last line is cut off when the store opens, and a line that is not a record is skipped
(and counted) when it is read. Files rotate at `file_mb` or after a day; the open file is closed when it is a day old even if no record comes, by the pruning that runs every 30 seconds in `osbc-cdr`, so what it holds is then under the retention.

Limits, in the `cdr` section of the configuration ([CONFIG.md](CONFIG.md)): `retention_days` (default 90), `max_total_mb` (default 512; the oldest closed files go
first, the open file never), `file_mb` (default 16), `fsync` (`batch`, the default: one fsync after each step of up to 2000 records; `always`: after each record;
`none`). `enabled: false` switches the records off (the script then has no CDR code at all).
At about 400 bytes a record the defaults hold roughly a million calls. **The disk is bounded by `max_total_mb`; a full disk never blocks a call**: the write
fails, the entries wait in memory for two minutes (one below 128 MB of shared memory), and the alarm `cdr.write.failing` is raised.

### Personal data and retention

Numbers are personal data. The retention is a limit, not a promise: records older than `retention_days` are removed with their file, and the defaults are the owner's
to confirm. Viewers see numbers masked (all but the last four characters; a number of four digits or fewer, such as 911, is shown) and cannot search by number
(that would reveal the digits one by one). Export needs `cdr.export` and is an audit record (who, how many rows, which filters were used, not what was searched
for). The Call-ID is shown as it is. Records are not encrypted at rest: use the encrypted disk of the appliance.

## High availability

In a pair only the active node handles calls, and a call that is up when the other node takes over ends there. Two things are copied: what a call that is up needs for its record (by
Kamailio, below), and the finished records (by the management service, after that).

### A call that ends on the other node

The node that sends the INVITE writes what it knows (identifier, start, numbers, direction, trunks, source, destination, emergency mark, recording mark) into the table `cdrl`, and writes it again at the
answer with the ring and answer times and the trunk and address that took the call. Kamailio copies each entry to the other node, within milliseconds. The node on which the call ends writes the
record and removes the entry on both nodes. So a call that was answered on one node and ended on the other has **one complete record**, whoever ended it: a BYE of either side, an administrator, the
time limit, an emergency call that needed the place. (A transfer by REFER is refused or passed on, never done by the SBC, so a transferred call ends by a BYE like any other; the transfer call has a record of its own, see [REFER](design/refer.md).) The identifier is made from the INVITE, so it is the same wherever the record is written:

- after two takeovers (there and back) there is one record: the entry goes back with the call;
- when the old node still knows the call and its timer ends it there too, both nodes write a record under one identifier. One is shown (next section);
- a call that rang at the takeover and is answered later belongs to no node: a takeover does not carry a call that is not answered yet. When its entry runs out (the time a call may ring, and 30 seconds; a 911 call, which may ring without limit, keeps its entry until the copy of the call is removed, about a minute after the takeover), its record is written with status 408,
  end cause `error` and `end_time` and `status` in `unknown`.

#### Two records of one call

The page, the detail and the export show **one** record for an identifier. The record of the other node is a claim: the link is authenticated, but a node that is faulty must not rewrite the history of this one. The order, the first rule that decides:

1. **The same call?** Start, Call-ID, calling number, both called numbers and the emergency mark must agree. If they do not, this node's own record is shown, and the conflict is counted and written to the log of `osbc-api` once an hour when there are new ones.
2. A record that knows how the call ended goes before one that does not (end cause `error`, or `end_time` in `unknown`).
3. A record of an answered call goes before one of a call that was not answered.
4. An end that a party or the script made goes before a node that ended its own copy of the call (`forced`, `max_duration`).
5. If both nodes ended their own copy, the earlier end is the end of the call: the later one ended what was over. Which of the two causes it is does not matter.
6. Otherwise this node's own record stays, whatever the other one says of the times.

What the other node can still do: add records of calls this node has none of, and, for a call this node ended itself or saw no end of, say how it ended. A record of it with the identifier of one of this node's and another start can stand at its own place on another page; this node's own is never hidden or changed.
The store itself takes a second record for an identifier only when the first does not know the end and the new one does.

**What a takeover can lose.** Never the identifier, the start, the numbers, the direction, the source, the ingress trunk or the emergency mark of a call whose copy arrived at all. Named in `unknown`, and never guessed:

| When | What the record cannot say |
|---|---|
| The call was answered in the last moment before the node failed, and the entry of the answer did not get out | `ring_time`; `answer_time` and `duration_seconds` if the state of the dialog did not get out either; `egress_trunk` and `dst` if the call could have moved to another trunk or address (failover, a list, a parallel rule); `recorded` if a rule records |
| The end of the call was seen by no node | `end_time`, `duration_seconds` (answered) or `status` (not answered) |
| The other node ran a release before this one | as in the first line: the entry is not sent, and the record is made from what the dialog brought (see "Known limits") |
| Nothing about the call is on the node (it was never copied) | there is no record. Counted in `cdr_unmade`, alarm `cdr.records.lost` |

**Clocks.** Start, ring and answer are of the clock of the node that answered, the end is of the node on which the call ended. If the two clocks differ by three seconds, the duration is wrong by three seconds; an
end that would lie before the answer is set to the answer. When the end is before the answer, or the call would be longer than any call may be (48 hours and one for the end to come), `duration_seconds` is named in `unknown` and is not a number. A record of the other node that ends more than a day ahead of this node's clock is refused. Give both nodes the same time servers.

**Cost.** Four short messages a call on the link between the nodes (the INVITE two, the answer one, the end one), 0.7 to 1.6 KB each with an entry. 6000 calls that are up hold 4 to 10 MB of the shared memory of each
node; at 30 new calls a second it is about 120 messages a second. A standby that starts is given the table once by Kamailio (about 5 MB at 6000 calls). These numbers are calculated from the size of the entries; the lab is to measure them.

### The finished records

Only the active node has the records of the calls that ended on it. **It tells them to the standby over the existing replication channel** as a sealed (encrypted and authenticated) class, in batches of at
most 200 records or 128 KiB, in two streams:

- **what ends now** goes with the next 5-second step, up to five batches a step (200 calls a second);
- **what is older** is looked at from the newest to the oldest: the active node names its records, 4000 at a time and by identifier and end time only, the standby answers which of them it does not have, and it is sent
  those. This takes at most a second of each 5-second step. After a restart of the management service on either node nothing is sent that is there: with 570,000 records the look took
  35 seconds, and an empty standby had the newest 5,600 with the first step and all of them after 10 minutes (measured with both stores on one machine, 2026-12-24). The newest 4000 are looked at again every 5 minutes, which finds a record that was
  written late and a standby that was rebuilt.

The standby keeps them in a separate store (`/var/lib/osbc/cdr-peer`) marked `source_node`, never sends them
back, and every record is checked again as untrusted input. The page, the detail and the export read both stores and give each record once. The copy is pruned every hour by `osbc-api` with the limits of the configuration that is running at that time (the section switched off does not keep what was kept), and its open files are closed when they are a day old.
What a node wrote after its last batch, and what it wrote as the standby, **the active node fetches from it**: it asks the standby for the identifiers of the standby's own records, the newest first, looks which of them its copy lacks, and asks for those. It does so when it becomes active, and looks at the newest 4000 again every 5 minutes. Records past the retention are not taken. See [HA-REPLICATION.md](HA-REPLICATION.md).

Why this and not a merge on read or a shared disk: the standby cannot read the other node's disk, and a query across the nodes would fail exactly when the
active one is down, which is when the history is wanted. The channel exists, is authenticated, and the volume is small.

## API

All routes need a login or an API token. Times are RFC 3339 in UTC.

| Route | Permission | |
|---|---|---|
| `GET /v1/cdrs` | `cdr.read` (viewer, operator, admin) | a page of records, newest start first. Query: `from`, `to`, `number` (digits, `+`, `*`, `#`, at most 32, matched against the calling and called numbers, original and asserted), `match` (`substring`, the default, or `prefix`), `direction`, `end_cause`, `trunk` (either trunk), `emergency` (`true`, `false`), `result` (`answered`, `failed`), `call_id` (exact), `cursor`, `limit` (1 to 200, default 50). An unknown or repeated parameter is a 400. Answer: `records`, `next_cursor`, `peer` (the copy of the other node's records was read), `partial` (lines of a file that were not records were skipped), `masked`. |
| `GET /v1/cdrs/{id}` | `cdr.read` | one record; 404 when there is none. |
| `GET /v1/cdrs/export` | `cdr.export` (operator, admin) | the same filters, as CSV (RFC 4180, with a header row), newest first, at most 10000 rows; a longer history is taken out in ranges of time. A cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading apostrophe, so a spreadsheet never reads it as a formula. Audited. One export at a time per 2 seconds (429). Its audit record is never left out for a budget (the budget of audited exports belongs to the export of the configuration), and an export that cannot be recorded is refused (503 `audit_unavailable`). |

At most three reads of the records go on at once in the process, and each ends with its request or after 20 seconds; two of them may be a page or an export and one is kept for the lookup of one record, and one login (or source address) has one page or export at a time. A read over that is answered 503 `busy` with `Retry-After`. A viewer gets the numbers masked and a 403 for the `number` filter. 404 `not_available` when the SBC keeps no records (the section switches them off). The cursor is
opaque; it holds the start time and the id of the last record, so a record that arrives while paging cannot make a page repeat or skip one.

## Alarms

`cdr.write.failing`, `cdr.records.lost` and `cdr.status.unknown`: [ALARMS.md](ALARMS.md#call-detail-records).

## Known limits (found in review)

- `osbc-cdr` holds the group of the signalling service for its control socket. The group also reads the private keys and the capture secret, and the socket does
  much more than the queue, so two cuts are made: the unit does not see the directories of those secrets (`InaccessiblePaths`, directories only), and the program asks
  the socket for `htable.dump` of a table of the queue and `htable.delete` of a name in one and for nothing else. The group is still held. A later hardening: split the service into a
  pump (holds the group, has no store and no network, and only moves entries from the socket to a socket of its own) and a writer (no group, reads that socket and
  writes the store).
- The records are budgeted (see "How a record is made", step 3), and the budget falls with `shared_memory_mb`. A site that ends more calls a second than its budget for longer than a moment loses records over that (counted, with the alarm `cdr.records.lost`). More needs more shared memory, or more tables (`cdr.Shards`) and a larger `MaxReply`.
- During a rolling upgrade nothing breaks, whichever node is upgraded first, but until both run this release:
  - a call that is **answered on the node of the release before** and ends on this one has a record with `ring_time`, and where they can differ `egress_trunk`, `dst` and `recorded`, in `unknown`. A call made before that release kept anything with the dialog has none (`cdr_unmade`);
  - a call that is **answered on this release and ends on the node of the release before** has **no record**: that release does not read the table. Its alarm speaks of queue entries that were not records, and counts one for all of them. So upgrade the standby, switch over to it once, and upgrade the other node; do not switch back before that;
  - a standby of the release before does not know the question which records it lacks: it is told the newest 50,000, newest first and once, and a record with `unknown` without that list. It is asked again every 5 minutes, so the rest follows after its upgrade;
  - a record whose direction or end cause the older node does not know is skipped and counted by that node (`osbc-api` logs it), and the rest of the batch is taken.
- `cdr.Restrict` is a check inside the process: it keeps a bug in `osbc-cdr` from asking for another command, it is not a boundary against an attacker who has the process (that one has the group, and so the socket). The boundary is the view of the system the unit gives, and the split into a pump and a writer below.
- The unit does not narrow `/run/kamailio` further (a `TemporaryFileSystem` with a bind of the socket would hold the old socket if the signalling service restarted and made it again): **to verify on the lab** whether `BindPaths` of the directory's socket survives a restart, and if not, leave it. The `jsonrpcs` module that `jsonrpc_exec` needs is loaded with its defaults; whether its own transports (a FIFO, a datagram socket) are opened at those defaults is to be read from the module's documentation of the installed version and, if they are, switched off (`transport`).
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
6. The record of a call that a takeover carries over is written by the node on which it ends, and says in `unknown` what that node did not have.

## What the lab must prove

Kamailio is not installed where this was built, so the generated script was only checked as text (`internal/render/cdr_test.go`: the hooks, every `sl_send_reply`
passes the refusal record, nothing from the network reaches the value except as hexadecimal). On the lab:

- `kamailio -c` accepts the script. The transformations used, `{s.encode.hexa}`, `{s.select,N,|}`, `{s.int}`, `{s.substr}`, `$T_reply_code`, `$(T_rpl($rr){s.substr,0,64})`, `$shtinc()`, `$dlg(from_tag)`, and a `route()` from `event_route[dialog:failed]`, have not been run.
- A call refused during maintenance (quiesce) has its record with the status that was sent (`$var(cdr_c) = "" + $var(mcode);`), not the text of the variable's name.
- A fork with a branch that loses, **by both ways its 2xx can come**: while the INVITE's transaction still exists (`onreply_route[MEDIA_REPLY]`, `FORK_ELECT`, `FORK_LOSER`) and after the call is answered (`LATE_REPLY`): the winner has one record, with its real duration, and its slot and media are not touched when the loser's BYE goes out (`forkbye` is set by `route[FORK_LOSER]` before the first `jsonrpc_exec`, and read by `event_route[tm:local-request]`).
- A call refused after routing from a source that is not a trunk (the license cap, no slot, a dialog that cannot be made) has its record with the egress trunk and direction `outbound`, not `unknown`; a call refused during maintenance is in the maintenance class (a planned quiesce does not raise `cdr.records.lost` at a realistic rate).
- A refusal flood from a trusted source (an INVITE the SBC refuses before its dialog, in numbers over 10 a second) is counted in `cdr_dropped` and leaves the admitted calls' records alone; `route[CDR_OVER]` reads `cdrrate` without an error when the entry is not there yet.
- One record, and one only, for each of: answered then caller BYE; answered then callee BYE; a 486 from the trunk; a 503 from the trunk; a CANCEL while ringing; an untrusted source (403); no route (404); an emergency call by each marker; a call ended by `dlg.end_dlg`; a call that reaches `max_call_seconds`; a recorded call.
- `htable.dump cdrq0` to `cdrqf` show the entries (the 16 tables fill evenly) and `osbc-cdr` empties them; killing `osbc-cdr` for a minute loses nothing; a full disk raises `cdr.write.failing` and calls still work.
- A takeover under load (6000 calls that are up; a switchover, a planned stop, a crash and a power cut): as many records as calls, one for each identifier, `cdr_unmade` stays at 0, and `kamcmd htable.stats` of `cdrl` is the same on both nodes before it and falls to 0 after the last call.
- A restart of `osbc-api` with a history of hundreds of thousands of records: the calls that end next are on the standby within 10 seconds.
- The export opens in a spreadsheet with no formula running; `Accept: text/plain` from the web interface works.
