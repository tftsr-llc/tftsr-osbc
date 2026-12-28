# Maintenance: quiesce and drain (M4.8)

## Decisions (owner, 2026-12-07)

1. **Quiesce first.** New calls are refused, emergency calls included, with one SIP answer; calls that are up go on. SIP OPTIONS gets the same answer, so the other side takes the SBC out of service.
2. **Wait with no time limit** until the last call has ended, then mark the SBC **drained**. The services keep running and keep refusing until the operator resumes, reboots or upgrades. (A call is still bounded by `max_call_seconds`.)
3. **The answer** is 503 by default; the operator may choose 480, 486, 488, 500, 502, 503 or 504. Settable through the API and the CLI now, and by the GUI when it exists (M3).
4. **Cancel** at any time. **Force** (administrator only, typed confirmation, audited) ends the calls that remain, emergency calls included.
5. The active node of a pair is never drained: it fails over with its calls.
6. A quiesced standby **stays quiesced and never takes over**. Consequence: if the active node fails while the standby is quiesced, neither node takes calls, emergency calls included, until an operator resumes the standby.
7. Only an administrator starts or cancels a quiesce; every role may see the state.
8. Decision 6 is built (M4.8f, below): the **standby** of a pair can be quiesced; the active node still cannot (decision 5).
9. While a single SBC is quiesced a **critical** alarm is raised.
10. Admin **API tokens** may quiesce, cancel and force, like an administrator who logged in.

## Built: the signalling behaviour (M4.8a)

`route[MAINT]` of the rendered configuration answers OPTIONS and new INVITEs while the table `maint` holds an entry `code`. A new call is refused after routing and before any state exists, so a stranger or an unrouted number gets the answer it always got. A 503 carries `Retry-After: 60`. A retransmission of a call admitted before the quiesce is absorbed, not refused. Refused INVITEs are counted (`maint_refused` in the stats table); a refused emergency call is logged at CRIT and is not counted as admitted.

The state is the file `/etc/kamailio/dbtext/osbc_maint`. The installer creates it when it is missing and never writes, removes or rolls it back afterwards, so neither an apply nor its rollback ends a quiesce, and a restart of the signalling service keeps it. A running service is told with `kamcmd htable.sets maint code s:503` (or `htable.delete maint code`); `htable.reload` is not used, it read the copy made at the start. It is not replicated to a peer.

**A damaged state file.** The signalling service does not start on a table it cannot read, and `kamailio -c` does not notice one. So the file is checked before each start of the service (`ExecStartPre`, `osbc-render -repair-state -root /`) and at each apply: anything but a whole table becomes the table that takes calls, and the start says so in the journal. Whoever writes the file must replace it whole (a new file renamed over it), and the command that will write it must share a lock with the repair, so that a damaged file is not replaced on top of a state written a moment later.

**Known limit.** SIP OPTIONS is answered to any source, as before, so anyone who can reach the SBC can see that it is quiesced.

## Built: the root helper (M4.8b)

`osbc-maint` (started by `osbc-maint.path`) takes a quiesce or resume request from the spool `/var/spool/osbc-maint`, with the same checks as the apply spool, so a taken-over management service can at most quiesce, resume and (since force) end the calls of the SBC it quiesced. The typed confirmation and the administrator check are the management service's, not the helper's. For a quiesce it:

1. refuses a quiesce on a node of a pair (decision 8), told by `/etc/osbc-ha-runtime/runtime.json`; anything but "not there" refuses too;
2. writes the state file and its record `/var/lib/osbc-maint/state.json` (what was asked, and since when);
3. if the signalling service runs, sets the entry and reads it back. A quiesce that is not confirmed in about 20 s is **taken back**, so a command that failed never comes into force at a later start. A stopped service takes the state up at its start.

A **resume** is told to the running service whatever else fails (a full disk, a held lock); if saving failed it says so, because a restart would bring the quiesce back. Without the management service, `maintenance resume` in the [console](CONSOLE.md) of the SBC does it; it first waits, up to 2 minutes, for a request that is being handled.

The state file and the repair before a start share a lock. A second lock keeps a quiesce and an apply that makes the host a node of a pair from crossing; such an apply is refused while the SBC is quiesced.

**What is shown** (`internal/maint`): `in-service`; `quiescing` (with the number of calls when known: `calls` is all that are left, with those being set up, which are in no count yet, and those that ended some seconds ago; `calls_up` is the number the dashboard shows. A script waits for `state` = `drained`, not for a number); `drained` (quiesced, the service confirms it, a count taken at least 5 s after the quiesce began says no call is up or being set up, and no media is left; the dashboard says "Drained" on the same decision, not because it counts no call); `not-in-effect` (the service does not do what was last asked). The status is published every 30 s, so `drained` follows the last call by up to that.

**Why media is looked at.** A signalling service that is killed can forget calls while the relay still carries their audio ([KEEP-CALLS.md](KEEP-CALLS.md)). With the relay on the same host, which a reboot would cut, `drained` also needs its ports to be free. A relay on **another host** is not affected by what is done to this one: `drained` follows the count, and says that calls made before a restart of the signalling service are not counted.

## Built: the operator command (M4.8c)

On the command line (`osbc-cli`), as an administrator:

```
api maintenance status
api maintenance quiesce {}              503; asks for confirmation at a terminal
api maintenance quiesce {"code":486}    another answer
api maintenance cancel
```

The same through the API ([API.md](API.md)). Both writes are audited with the user; the first time a quiesce is seen drained the audit log gets `maintenance.drained` (once more after a restart of the management service during the same quiesce). While calls are refused, or a request is not in effect, the **critical** alarm `maintenance.quiesced` stands (raised within 30 s). One maintenance request is handled at a time.

If the management service is down, `maintenance resume` in the [console](CONSOLE.md) ends a quiesce. A cancel is not held up by the write limit or by an audit log that cannot take records. A cancel the signalling service does not confirm stays on the record, so the alarm stands. Admin API tokens hold the permission like admin sessions (decision 10).

**An upgraded host** needs the new image's `/var/spool/osbc-maint` and `osbc-maint.path`; without the spool the service starts, shows the state and answers quiesce and cancel with 404. The spool is looked for at the start of the service only.

## Built: force (M4.8d)

```
api maintenance force {"confirm":"END ALL CALLS"}
```

(`POST /v1/maintenance/force`.) It ends what is left of a quiesce, **emergency calls included**: a BYE to both sides of an answered call (`dlg.end_dlg`), a CANCEL of one that is still ringing (`tm.cancel`). It is refused unless the running service confirms the quiesce, and stops if the SBC takes calls again while it runs.

**It says done only when no call is left.** What a command answers is not proof: a CANCEL reports success when the call was answered a moment before, and that call then gets a BYE on the next round. What the caller of a cancelled call hears is the final answer of the other side (normally 487).

The audit log has who asked, the number of calls last counted and whether it failed; the journal of `osbc-maint` names each call and what was sent to it.

**Limits.**
- Calls are ended at no more than 200 a second. A burst of thousands exhausts the memory of the signalling service, which then drops the hang-ups and answers `ok` all the same; for that reason too, a call still up 10 s after its BYE gets another.
- One run works for 60 s and then says how many calls are still there: force again. At 200 a second that is not far above 6000 calls, so **expect to run it twice on a full SBC**. A side that does not answer its BYE keeps its call for about half a minute. While a run goes on a cancel through the API is answered `busy`; root's `osbc-maint resume` is not held up.
- The calls are listed over the control socket itself (`internal/binrpc`), up to 16 MB of reply, and each is then asked for by its Call-ID and From-tag; `kamcmd` stops at 128 KB, which is about a thousand calls. `osbc-reaper` and the dialog count of the status list them the same way. Proved against a real SBC with 1500 calls and 64 MB of shared memory; 6000 has not been load tested.
- Kamailio 6.1.5 skips the end event of a call (a few in thousands) when a BYE it made is answered before it has finished sending. The slot and the media session are therefore also released as each such BYE is made (`event_route[tm:local-request]`), which covers force and the call timers.
- Calls the signalling service forgot at a restart have no dialog, so force does not end them; their media keeps the SBC from being shown `drained` until the relay lets go.

## Seeing the calls

```
api calls list
```

(`GET /v1/calls`, `maintenance.read`.) Every call that is up or being set up on this node: the answered ones first, the oldest first, then the ringing ones. Each has its Call-ID and the source address it came from; an answered one the trunk it was sent to, when it was answered and how old it is; a ringing one `"ringing": true` and how long it has rung. The list is made every 30 s; a call that has just ended may show once more. The alarm `license.calls.full` says that a hard number of calls is reached: look here for a dead one.

## Ending one call

```
api calls end {"call_id":"the Call-ID"}
api calls end {"source":"192.0.2.10","confirm":"END RINGING CALLS"}
```

(`POST /v1/calls/end`, administrator, audited.) Nothing ends a call but a BYE from a side of it and a person, so this is how a call that no side will end is ended (a dead peer, a lost ACK). It sends a BYE to both sides of an answered call and a CANCEL of one that rings, **an emergency call included**, and needs no quiesce. Every call with that Call-ID is ended (a Call-ID is chosen by the caller). The standby of a pair refuses: ask the active node. It answers when the call is gone; 409 when there is no such call. The alarm `calls.long` names the Call-IDs of long calls. A media session that has no dialog any more (after a restart of the signalling service) is not reached by this: see [releasing a media session without a call](#releasing-a-media-session-without-a-call).

With `source` (an IP address, instead of `call_id`), every call that is **ringing** from that address when the command is given is ended, emergency calls included (`confirm` must be `END RINGING CALLS`); answered calls from it are left and never get a BYE, and calls that arrive after the command are left. New calls from the address are not refused. It works for 60 s; with more calls than that allows, ask again.

A ringing call that has no transaction (a copy of the other node's ringing call, after a takeover or a restart) cannot be cancelled: its dialog is removed instead, once it is a minute old; the removal takes up to about 20 s more, and changes only the tables of the node that does it. The active node of a pair also removes these by itself once they are a minute old.

**A leftover on a standby.** A call whose end the standby never heard of (a lost replication message, a cut HA link) stays in it: nothing ends it by time, and once that node is active it counts against the license. `calls list` there shows it and `calls end` removes it (the standby itself refuses, so after the takeover). Bounding it without a person needs the two nodes to compare their calls, which is not built.

## Releasing a media session without a call

A session of the media relay whose call has no dialog, and that nothing proves to be ended, holds its ports until the relay is restarted, which ends the audio of every call. `osbc-reaper` does not release it (the rule: no call is dropped but by a person or a BYE); a person can, one at a time. These are: sessions made before the signalling service was started or before the node became the active one, sessions labelled as of an emergency call (a marked emergency call of the emergency class, or a dialled 911 that the guarantee admitted), and sessions whose times do not agree. `media.sessions.unproven`, `media.ports.high` and `media.ports.critical` point here.

| Where | List | Release one |
|---|---|---|
| `osbc-cli` | `media sessions` | `media release CALL-ID` (at a terminal; asks for the phrase) |
| Console of the SBC | `media sessions` | `media release CALL-ID SEEN` (warns, then asks for the phrase) |
| API, scripts | `GET /v1/media/sessions` (`api media sessions list`) | `POST /v1/media/sessions/release` with `call_id`, `confirm` and `seen` (`api media sessions release {...}`) |

Every role sees the list. Releasing needs `maintenance.manage` (administrator), as `calls end` does, and is in the audit log. A release through the API or `osbc-cli`, refused attempts too, is recorded with the Call-ID, the phrase (when it is one of the two) and the `seen` mark; whether the session is of an emergency call, when it was made, its last packet and its ports are added when the request came as far as finding it in the list. A release that was made also records the last packet time at the release (`last_packet_at_release`, or `never`). The console records the command line (Call-ID and `seen` mark), the phrase when it is one of the two, and the last packet time at the release.

The list has, for each session, the Call-ID, how long ago the relay made it, when its last media packet came, its ports and whether it is labelled as an emergency (911) call. Judge from these. **No emergency mark does not prove that the call is not a 911 call**: the label is set only on calls that the SBC knew to be one when the session was made, so a call to 911 by another number or name, a call-back from a 911 centre that carries no emergency mark, or a marked call from a source that may not mark, has none. A recent packet means somebody is sending audio. A long quiet does not prove that the call is over (a call on hold, a silent open line). Nothing is chosen for you and there is no release of several at once.

**The phrase.** `CUT THE AUDIO IF IN USE`; for the session of an emergency call `CUT THE 911 AUDIO IF IN USE`, after a warning of its own. The wrong one releases nothing.

**What you saw is what is released.** Each listed session has a `seen` mark (when the relay made it). The release asks for it: `osbc-cli` sends the mark of the lines it showed you, the console takes it as the second word, a script copies it from the list. When another session has taken the Call-ID meanwhile, nothing is released.

**Audio that is flowing does not refuse a release**: the phrase says that it is cut. Judge by the last packet time. On the console of the SBC, `media sessions` asks the relay for it as it lists (a line that says `(as listed)` could not be asked); in `osbc-cli` and the API it is as of the list, up to a minute old (`listed_at`). After a release, the last packet time the relay gave just before it is shown and is in the audit log.

**What is not covered.** The signalling service and the relay are asked just before the release, not in one step with it. A new call with the same Call-ID between that last look and the release is not seen, and a packet in that moment is not in the recorded time.

**Refused** (nothing is released): a session made at another time than the mark says; a session whose call the SBC holds a dialog of (end it with `calls end`; the signalling service is asked again just before the release); a session that is not in the list; a list older than five minutes; a listing of the dialogs that cannot be read; the standby of a pair, or a node whose role is not known; a relay that holds sessions of the other node or does not answer.

The list is made by `osbc-reaper` every minute (`/run/osbc-reaper/held.json`, at most the 5000 oldest; the count of all is shown, and sessions that the relay could not be asked about are only counted). The release is made by the root helper `osbc-maint`, which reaches the relay on the loopback for it. A relay on another host is neither listed nor released. The web interface has no page for this yet.

## Built: manual switchover (M4.8e)

`POST /v1/ha/switchover` (administrator or an admin token, audited) asks the **active** node to hand the role to its standby. The management service calls the HA service through `/run/osbc-ha-sync/control.sock` (the folder of the replication socket; only the management service's user may use it, checked by the kernel's record of the other end). The node refuses at once, with the reason, unless it is the active node and its standby is seen on **both** heartbeat paths, says it is ready, reaches the gateway and has answered since this node last lost the gateway. A request that is taken stands for 30 s and is spent when the node hands over (a standby that does not become ready in that time leaves it unanswered, and nothing later carries it out). The hand-over is the one the gateway-loss rule and a planned stop already use: the node releases the virtual addresses, says in its heartbeats that it handed over, and the standby takes the role at once, with no fence. A node that cannot release its addresses stays active and says so (`ha.release.failed`); a node that changed role less than 2 minutes ago refuses the request (a retried or replayed request must not reach the node that has just taken over and send the role back, every call with it). The request is asked once: if the release fails the request is spent, the node stays active and the alarm says so, and the answer `asked` only says the node took the request, so look at the status of the pair. A request that is not answered in time, or is turned away as busy, is answered 503 (it may still be carried out), not as a refusal. If the standby cannot take the addresses (a fault of its own), the node that handed over takes the role back after the hold-down, so the pair is never left with no active node by a switchover. A standby that dies between the release and its own take leaves the pair with no active node until the fence rules act (the site's policy applies). There is no switch back: the old active node stays a standby (decision of the gap analysis: no second glitch).

**The media of the calls.** A switchover is refused while the standby does not have the media of every call that is up, because those calls would have no audio afterwards. The refusal says how many calls, and how many of them are emergency calls. The standby loads them by itself, so try again after half a minute. An administrator who cannot wait types the phrase that the refusal names, for example `3 CALLS LOSE THEIR AUDIO` (in the web interface it is asked for after the refusal; in the API it is `confirm`). The phrase is refused when more calls are missing by then than it names, and it is in the audit log. On the console of the SBC, `ha switchover` is refused with the same words, and `ha switchover anyway` asks for the phrase (it is typed, never part of the line) and records it in the audit log as the API does. The commands that stop the active node (`restart`, `poweroff`, `ha leave`, `service restart ha`) take the phrase too, after the word `anyway`; a `systemctl stop` or a shutdown that cannot ask anybody waits for 10 seconds at most and goes on. New HA settings are held until the standby has the media or a switchover is confirmed ([Actions that would cut audio](HA-REPLICATION.md#actions-that-would-cut-audio)). How it works: [HA-REPLICATION.md](HA-REPLICATION.md#every-session-on-both-nodes).

## Built: a switchover from either node

The web interface is one interface for the pair, so **Maintenance, Pair switchover** works on whichever node the operator is logged in to, and the page says which node it is on and what will happen. On the **active** node the button is "Switch over to the standby" and the role goes to the other node. On the **standby** it is "Switch over: hand the active role to this node": `POST /v1/ha/switchover` on the standby makes the standby's HA service ask the active node, over the authenticated link of the pair (the sync channel, see [HA-REPLICATION.md](HA-REPLICATION.md)), to hand the role over. The **active node** decides, with exactly the rules above (the asking node seen as a standby on both heartbeat paths by the active node's own heartbeats, ready, reaching the gateway, and the 2 minute rest after a role change), and the reason of a refusal comes back to the caller in plain words. Asking again within 10 seconds of the last request of the peer is refused ("asked a moment ago"), so a standby that asks in a loop does not make the active node check at that rate. A quiesced standby is told to resume first. The page then watches `/v1/overview` and says "The pair switched over: Node 1 is now the active node" (or that it did not happen after a minute, or that the standby did not take the role in time). The audit record names the caller and, on a standby, says the request was forwarded (`node_role=standby`, `forwarded`). A node that is not in a pair still answers 404 `not_available`.

The same page, on the active node of a pair, offers **Quiesce the standby** (and, while the standby is quiesced, **Resume the standby**: see the next section), and on the standby says what it can do (quiesce this standby, or hand the role to it). The **Recordings** page of a standby says "This node is the standby; calls and recordings are on Node N (address)" with a link to that node, because the active node holds the calls and their recordings.

## Built: the standby quiesced from the active node (the one interface of the pair)

The operator of a pair works at its management address, which is always the **active** node's, and the active node is never quiesced (decision 5). So that node asks its standby, over the authenticated link of the pair, to quiesce or to resume:

- `POST /v1/maintenance/peer/quiesce` (`{"code": 503}`, default 503, one of 480, 486, 488, 500, 502, 503, 504) and `POST /v1/maintenance/peer/cancel`, permission `maintenance.manage` (administrator), audited (`maintenance.peer.quiesce`, `maintenance.peer.cancel`, with the code and the caller). No account or credential is added. The answer is `{"action", "code", "state": "done"}`.
- The active node's service refuses at once, without sending anything, when it is not the active node (409 `refused`; a standby quiesces itself from its own Maintenance page, as before), when it does not see the other node's heartbeats on any path ("not online"), when the pair status is not known, or (for a quiesce) when the other node is not seen as the standby. A host that is not in a pair answers 404 `not_available`. One request at a time (409 `busy`).
- The command goes through the HA service's relay (`osbc-ha` alone holds the key of the pair, and sends it with the same handshake, MACs and fresh nonces as every other frame, so a recording of it is of no use on another connection) as op `maint` (`{"op":"maint","action":"quiesce","code":503}` or `{"op":"maint","action":"resume"}`; plain class: nothing in it is secret, and it is refused in the sealed class). The standby's service takes it only while its own fresh status says it is the standby, accepts nothing but those two actions (a code is 100 to 699 and the helper holds it to the seven answers), and carries it out with **its own maintenance helper**, so every rule of the standby's quiesce still applies there: it must be a fresh standby and the pair healthy. A command that reaches an active node is refused (`this node is not the standby of its pair`), so a standby can never quiesce the active node. The standby's audit log records it (`maintenance.peer.quiesce`, actor `replication`).
- The standby's refusal comes back to the caller as 409 `refused` with its reason ("the standby refused: the pair is not healthy (ha.peer.lost) ..."); a standby that does not answer is 503 `unavailable` (the command may still have been carried out: look at the pair panel); a helper that has not answered in time says so.
- Resume is not refused for what the pair looks like (taking calls is always allowed), only when the other node is not heard at all. `maintenance resume` in the standby's own console and the standby's own Maintenance page work as before.
- The page shows it under **Quiesce the standby** (answer code, the usual confirmation) and **Resume the standby**; the Pair panel's peer row (**Quiesced**) follows from the heartbeats within a few seconds.

**`ha.failover` after a switchover.** The alarm is the notice, kept for 10 minutes, that a node took the role. After a switchover the node that handed over still carries it from the time it took the role, so it used to refuse to be quiesced ("the pair is not healthy (ha.failover)") although the pair was healthy. A node that is the standby now is not refused for `ha.failover` any more. This is safe: the notice does not make a node take over or stop one from being kept from it (a quiesced standby takes no role whatever alarms stand: tested), the alarms of a pair that is in trouble (`ha.peer.lost`, `ha.path.lost`, `ha.gateway.lost`, `ha.fence.hold`, `ha.fence.failed`, `ha.split.brain`, `ha.release.failed`) still refuse, and the active node is still refused for being the active node.

## Built: a quiesced standby (M4.8f, decision 6)

The helper quiesces a node of a pair only when the status file of the HA service (`/run/osbc-ha/status.json`, written by that user, fresh, within 10 s, and with none of the alarms of a pair in trouble: a lost peer or path, a gateway lost, a fence on hold or failed, a split brain, a failed release (`ha.failover` is not one of them: see below); the file also says "promoting" before a fence starts) says the node is the **standby**. The active node, a node whose role is unknown or stale, one that is promoting, and a host whose HA user cannot be found are refused with the reason. The HA service reads the helper's record (`/var/lib/osbc-maint/state.json`: root's, a plain file nobody else can write, small, a SIP code in it) at every step: a quiesced standby **takes no role and fences nobody**, says in its heartbeats that it is **not ready**, so a switchover is never handed to it, and raises the critical alarm `ha.standby.quiesced` for as long as it stands. After the running service has confirmed, the status is read again: a node that is no longer the standby (the active node died meanwhile) has its quiesce taken back. A quiesced standby also says in its heartbeats that it **defers** (the flag a node sets when it handed over), so a peer that restarted and is a standby with the higher id takes the role instead of both nodes waiting; and a node that is active and quiesced (it took the role in the moment between the check and the record) stays ready to hand over and raises the critical alarm `ha.active.quiesced`. A record that cannot be believed (missing, damaged, another owner, writable by others) says "not quiesced": a node that will not take over is the costlier mistake. The HA service reads the record in its usual place only, so a helper started with another `-root` or `-state-dir` does not quiesce a node of a pair.

**Known trade-off.** A resume that the running service does not confirm leaves the record in place, so the standby stays kept from taking over (and the alarm stands) until the service answers: the node must be put right then in any case.

**Consequence (owner, decision 6).** While the standby is quiesced the pair has no failover: if the active node fails, neither node takes calls until an operator resumes the standby (`maintenance resume` in its console, or cancel in the API). A node of a pair that was quiesced as a single SBC is still refused when it is made a node of a pair (cfgstore).

## Shutdown and reboot

A shutdown or reboot that somebody asks for waits for the calls first: the console's `restart` and `poweroff`, the power button, the hypervisor's "shut down" (ACPI or the guest agent), and `systemctl reboot` or `poweroff`. A **forced** power off (the hypervisor's "stop" or "reset", the fence of the HA peer, pulled power, `--force`) runs nothing and ends every call.

**What happens to the calls**

| Node | What is done | When it goes down |
|---|---|---|
| Single SBC | new calls are refused with `503`, **911 included**, and OPTIONS too, so the carrier or ESInet takes another route. BYE, re-INVITE and the rest of a call that is up work as always | when no call is left and no [session of the relay without a call record](HA-REPLICATION.md#actions-that-would-cut-audio) had a packet in the last 2 minutes |
| Active node of a pair, standby there | nothing is refused. The signalling, the addresses and the audio are the pair's: **the calls go to the standby with the addresses** | as soon as the standby has the media of every call; until then the node goes on serving |
| Active node of a pair, no standby that can take the role (none heard, or quiesced) | as a single SBC. A standby that comes back during the wait takes the calls, and the refusal ends | |
| Standby | nothing: it carries no call | at once |

On a pair there is no wait for "this node's calls to end" after the hand-over: the hand-over moves the addresses the calls use, so they are the other node's calls from that moment. Waiting is only for the standby to have their media.

**Sessions without a call record.** After a restart of the signalling service or a takeover the relay can hold sessions that no call has. The wait asks the relay about them once no call is counted (on a pair: once the hand-over would cost nothing else) and goes on while one had a packet in the last 2 minutes, then ends although the silent sessions are still there and their ports bound. A relay that does not answer, a session that cannot be asked about and a last packet that the relay does not give count as audio: the wait then ends only at its limit or with `anyway`. A held call with no record that is silent for 2 minutes ends with the shutdown (accepted by the owner). On a pair a recent session holds the hand-over too, because the standby is compared over the calls with a record only.

The limit of the wait is `timers.shutdown_wait_seconds` ([CONFIG.md](CONFIG.md)): 15 minutes unless it says otherwise, one hour at most. **Calls that are still up at the limit end.**

**The second, forced command.** `restart anyway` or `poweroff anyway` in the console ends a wait that runs and waits for nothing itself. When calls would be cut it asks for the phrase that names them. Give it from a second login, or after leaving the first.

**Cancel.** `restart cancel` or `poweroff cancel` ends a wait that was started in the console: nothing goes down and new calls are taken again. `maintenance resume` does the same. A shutdown asked from outside (power button, hypervisor, `systemctl`) is queued by systemd and cannot be cancelled: `maintenance resume` then takes new calls until the machine goes down, and the wait does not refuse them again. The cancel command reports success only once the wait has ended and calls are taken again.

**While the system is already going down** the console asks systemd for nothing more: `restart` and `poweroff` say so, and the `anyway` forms only end the wait. A shutdown that is under way is never changed into the other kind.

**What is left behind is tidied.** A wait that was killed, or a shutdown that systemd did not carry out, would leave new calls refused. With no wait running for two minutes on a system that runs on, `osbc-shutdown-tidy.timer` takes them again. On a pair, the active node refuses only after no standby has been there for 5 seconds: one status that cannot be read refuses nothing.

**While it waits** the web interface and the API stay up (the state is published, and resume, force and end a call are carried out).

**What the person sees.** The console prints what is waited for, how many calls are up and how long is left, when the number changes and every 30 seconds. A wait asked from outside writes the same lines to the system console (the screen of the machine, or the hypervisor's console) and the journal. The alarm `maintenance.quiesced` is raised while new calls are refused.

**Audit.** The console's command is recorded as every command is, with how the wait ended (`outcome`) and the calls that were up then (`calls_left`). A shutdown asked from outside is recorded as `console.shutdown` by `system`, at its begin (calls up, limit) and end (`outcome`: `drained`, `hand-over`, `standby`, `forced`, `limit`, `passed`, `aborted`, `cancelled`).

**After the boot** the SBC takes calls: the refusal of a shutdown is kept in the running signalling service only. A quiesce that a person made stays, with its answer.

**What the hypervisor may cut.** The wait is only as long as whoever powers the machine off lets it be.

- A "shut down" of one virtual machine usually gives up after its own timeout and leaves the machine running (the wait goes on). If it is set to force a stop after the timeout, it cuts the calls: do not set that for an SBC, or make its timeout longer than the wait.
- When the **hypervisor host** itself shuts down or reboots, its own limit per guest applies and it then powers the guest off (for example the stop timeout of a guest in Proxmox VE, `SHUTDOWN_TIMEOUT` of libvirt-guests, the shutdown delay of VMware autostart; minutes by default). Raise it above the wait, or move the calls first (`ha switchover`).
- A UPS that shuts hosts down on battery is the same: the wait must fit into what the battery gives.

How it is built: `osbc-quiesce.service` does nothing while the system runs; its stop is the wait, and it is ordered after everything a call needs, so systemd stops none of that until the wait is over. `reboot.target` and `poweroff.target` are given two hours instead of 30 minutes.
