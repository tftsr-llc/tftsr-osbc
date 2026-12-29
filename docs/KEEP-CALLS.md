# Calls that survive a restart of the signalling service

Nearly every commit restarts Kamailio (it reads its script and most tables only when it starts). RTPEngine goes on, so the audio of the calls that are up goes
on. This document says what happened to their signalling, how they are kept, and what a commit still harms.

## What happened before (measured)

Kamailio 6.1.5 of the image, in containers; ten calls up (nine answered, one of them held, one ringing), then the service is restarted and each side does
something. "404" is the SBC's answer; the other side hears nothing.

| | Alone: clean restart, a crash of one process, `kill -9` of all | Pair: one node restarts | Pair: both restart within a second |
|---|---|---|---|
| BYE of the caller, of the trunk | 404, the other side is not told | works, once the peer has sent the calls (0.3 to 1 s; 404 before that) | 404 |
| re-INVITE of the caller, of the trunk; UPDATE; INFO; a held call | 404 | works | 404 |
| a call that rings | lost: the trunk's answer is dropped and the caller hears nothing until it gives up | lost, and it goes on counting (its slot was still held at the end of the test) | lost |
| a new INVITE with the Call-ID of a call that is up | **taken: it goes to the trunk under the media session of the call that is up** | refused (482) | **taken** |
| call slots, the license's number, limits of a trunk | 0, so the SBC takes more calls than it may | right | 0 |
| call detail record | none | not looked at; the peer's copy of the call lacks what the answer added to its record | none |
| relay sessions | left until osbc-reaper finds them idle (an hour) | released by the BYE | left |
| caller on TCP: its BYE on a new connection; a BYE to it | 404; 404 | not measured | not measured |
| topology hiding on | the same as without | the same (the contacts come back too) | the same as alone |

A commit is offered to the standby as soon as the active node has applied it, so the two restarts of a pair are close together: that is the case in which the
lab lost calls. What the peer sends back is also not all of a call: the dialog module copies the variables of a call when its INVITE goes out, not when it is
answered; the sockets are not copied; and the call begins its longest time (`timers.max_call_seconds`) anew.

## The ways, compared

| Way | Found | Verdict |
|---|---|---|
| `dialog` `db_mode` 1 or 2 (every change, or every few seconds) with `db_text` | the whole table is in memory and every update is a search through it: 25 rows a call, 150,000 rows at 6,000 calls, 140 new calls a second | no |
| the same with `db_sqlite` or `db_redis` | not in the image (`db_text`, `db_flatstore`, `db_cluster` are); 140 calls a second are about 3,500 row writes a second in the path of the calls; covers the dialogs, not the tables | no |
| **`db_mode` 3 (written at the end, read at the start) with `db_text`** | exact, since it is written after the last process that handles calls has ended; costs nothing while calls are up; also written when one process crashes and Kamailio ends itself. The time left, the sockets, the profiles and the ids are right, and it is read before a port is opened, so there is no 404 in between | **chosen for every end that is not a kill** |
| fetching the calls from the peer (DMQ) only | works for one node, not alone, not when both restart; incomplete (above) | stays as it is, for a standby and for a node that has nothing of its own |
| a copy every few seconds, made by `dlg.dump_file` (one line of JSON a call) | 3,000 calls: 5.1 MB, below 0.3 s in the process that serves the control socket; the calls are not held up | **chosen for `kill -9`, the kernel's OOM killer, a crash that hangs** |
| fewer restarts: reload instead | of the kinds of commit tried (a route, a trunk, a routing rule, a timer, a limit) only a plain route touches a table, and `routes.cfg` changes with it; everything else is script. `htable.reload` keeps what was read at the start | not built. A restart now harms only calls that ring; a reload would save those for one kind of commit |

Measured with `db_mode` 3 on an emulated x86_64 (a real machine is several times faster): 3,000 calls are written in 2 to 5 s and are back 1.8 s after the start;
6,000 calls 8 s and 3.9 s. `db_fetch_rows` must be 0: `db_text` finds every portion from the beginning again, and 3,000 calls took 10 s with the default. Loading
takes much more shared memory for a moment than the calls take afterwards ([Memory](#memory)).

## How it works

1. **Before a planned stop, `osbc-keepcalls drain`** (`ExecStop` of the unit, so a commit, a rollback, a commit that goes back without its confirmation, an upgrade and `service restart` of the
   console all have it) waits for a moment in which no call is being set up: up to 20 seconds. **Every call to 911, with an emergency marker or back from a PSAP has 60 seconds of its own**, from the moment
   it is first seen, also when it arrives while the wait goes on; after 150 seconds in all the wait ends whatever happens. After 10 seconds new calls get 503 with Retry-After, so that the moment
   comes; **never a call to 911**, one with an emergency marker, or a PSAP's call back (`Priority: psap-callback`, RFC 7090) from a trusted source. Then the service stops anyway. A call that is
   cut gets 503 with Retry-After, so the side that calls can try another way at once, and its branch to the trunk gets a CANCEL. The journal and the answer of the commit say how many calls were
   cut. Most calls that are answered at all are answered in 20 seconds; a PSAP that is busy answers later, and by 60 seconds a caller has been answered or has given up. No wait on a
   standby (its calls are copies) and none when the host itself goes down.
2. **Kamailio writes its answered calls when it ends** (`dialog`, `db_mode` 3) into `/run/osbc-calls`: a directory of the service's own user, mode 0700, **in
   memory** (`/run` is a tmpfs). A reboot empties it, which is right: the relay's sessions are gone too.
   When the service has ended, for whatever reason, `osbc-keepcalls ended` (`ExecStopPost`) notes the time by the clock of the running host, which nobody sets.
3. **`osbc-keepcalls watch`** (a unit of its own) makes a copy of the calls in the same directory every 5 seconds while the service runs (more seldom when that takes longer than a
   twentieth of the time). It also publishes how many calls there are, which is what a person is told before a commit.
4. **Before Kamailio starts, `osbc-keepcalls restore`** (`ExecStartPre`) reads what there is and writes the tables Kamailio reads. Whatever it cannot use it sets aside,
   writes empty tables and says so (alarm `signalling.calls.lost`, for an hour, also while the service is down and after it has been started again). Kamailio reads them before it opens a port. Variables of a call that nothing asks for any more are left out.
5. **`osbc-keepcalls confirm`** (`ExecStartPost`) waits until the service answers and looks whether each call it was given has its variables; the number that went wrong is taken off
   the result, with the alarm, and holds back the standby of a pair. Then it empties the tables, so nothing of a call stays there that is not needed.

### The media relay

A new configuration of the media relay restarts both services, through `osbc-relay-restart.service`: the signalling service stops first, with the wait of step 1 while the relay still works; then the
relay restarts; and the signalling service starts whatever becomes of the relay, also when the helper that asked for it has ended meanwhile.

**The signalling service never waits long for the relay**: nobody reaches 911 meanwhile. Its unit is not ordered after the relay's. `restore` waits for a relay that is starting or stopping, for 14 seconds
at most (6 for one that ended by itself and that systemd starts again), and its questions to the relay have 2 seconds each. It waits only when there are calls with audio to bring back: Kamailio takes a relay that
comes after it within some seconds. A relay that does not stop is
killed after 25 seconds (its unit had 60; the step after it, which takes the kernel's forwarding away, needs up to 20, and cut short it leaves the kernel module in use). A relay that is not running
raises `media.relay.down`. Measured with the units of the image under systemd, on an emulated processor, two calls up; the time is the one in which an OPTIONS had no answer:

| | Without signalling | Relay |
|---|---|---|
| Only the signalling service restarts | 1.1 s | goes on, both calls go on |
| New configuration of the relay | 2.8 s | runs |
| The relay fails to start | 7.6 s | systemd tries again every 3 s |
| The relay hangs at its start | 15.2 s | given up after 60 s, and tried again |
| The relay hangs at its stop | 15.4 s | killed after 25 s, then runs |
| Both are killed | 4.6 s | runs |
| The host starts; the relay starts, fails, hangs | up 4.0, 9.1 and 17.1 s after the start of systemd | |

**A relay that was started again has forgotten the calls, and they are not ended.** `restore` compares how long the relay runs with the age of what was saved. A call with audio that the relay does not list then, or a call without audio,
is brought back like the others: nothing but a BYE or a person ends a call. Its audio is gone, the result counts it (`silent`), and the alarm `signalling.calls.silent` names how many there are. The same when the
relay does not run. When the relay says how long it runs, only that decides; when it does not, one that knows none of the calls is taken for a new one.

**The relay is asked again** when signalling is up, by `confirm`: it may have come late, with the sessions of its database, or a call may have got a new session by a re-INVITE. Every call it lists is taken off the
count. While the relay is still starting nothing is said: `confirm` asks for 10 seconds, then `watch` goes on, every 5 seconds.

**What the relay is asked** by this service is `list`, `statistics` and nothing else. Its command `cli` has a table that also says which sessions have ended, but the answer is one string, and RTPEngine ends itself with SIGABRT on a string
of 100,000 bytes, which is some 700 calls: all audio would be gone. A test keeps the command out of the code. 
On a pair the relay reads its session database before it answers anything (2,000 sessions: 0.6 s to the first answer, all of them in it), so there is nothing more to wait for. That database holds what
the **other** node wrote: the calls this node took over from it are there and go on, those that began on this node are not.

### What is brought back

- From **a save of a clean end**: every answered call in it. A clean end without calls is a save as well: the copy is not looked at then. (Kamailio does not write a
  table that was empty and stays so. `restore` therefore puts one row of no call into the table of the variables, and a table that still has it was not written.)
- From **the copy**, when there is no save (a kill): only a call whose session the media relay **on this host** still holds. A call that ended after the copy was made has no
  session any more, so it does not come back. The relay goes on listing a session for 5 seconds after its end (`delete-delay`), and nothing says which those are.
  So a call that ended just before the kill comes back for a moment: `confirm` looks again 7 seconds after the start, when the relay has forgotten what is over, and
  ends those that have no session any more: the relay had their session and dropped it, so a BYE or a person ended them before the kill. A relay that was started since, or does not say since when it runs,
  proves nothing: no call is ended then. It looks at no other call. A call without audio (MSRP alone) has no session to
  look for and comes back. With a relay on another host nothing proves which calls with audio are still up: those are not brought back after a kill, with the alarm.
- **What the memory has room for**, calls to 911 and with an emergency marker first ([Memory](#memory)). The rest is counted as lost, with the alarm.
- On **the standby of a pair**: nothing. Calls end while it is down, and only the active node knows; it sends the calls it has.
- A call that was not answered never comes back: its transaction is gone.

A save or a copy older than 2 minutes is not used: both sides have given up on what they sent meanwhile, and calls have ended unseen. A call keeps the time it began, and its record has the time of the answer and the trunk that answered. It gets no
deadline: nothing ends it by its age.

### What is made again from the calls

The other tables that belong to a call are not saved but made from the call's own data, so one rule holds for both sources: the slot (`calls`), the contacts of topology hiding
(`topo`), the list of the calls a rule records (`recq`), the call's identifiers for i3 logging (`i3call`), and what was written of the call when it was answered: `up` (the copy a pair keeps), `live` and `src` (the list of calls), `xdlg` (transfers), `recc` (the codecs of a recorded call), and `age` or
`longc`. A call that was older than `max_call_seconds` at the start is in `longc` at once; the age of a younger one is counted from this start, so the alarm `calls.long` can come up to that much later. Counting: the license's number and
the calls of a capped trunk are the dialog's profiles; they are worked out for the configuration that starts, not the one that ended (a trunk that got a cap counts the calls it already has).
A call remembers the address of its trunk, so a trunk that the commit renames or removes still ends its calls. The address the call was sent to is not asked about again while its trunk still sends calls there (its host, also a host name with other addresses as sources, its alternates and called proxy elements); one that was taken out of the trunk has to be trusted by the new configuration, or the call takes no re-INVITE or REFER. New calls from it are refused as from any stranger.

### Callers on TCP and TLS

The connections end with the service. A caller's own request comes on a new one and is taken. To reach the caller the SBC connects to the address of its Contact. A caller that does not listen
there (a client that only waits on its old connection) is not told when the other side hangs up: the trunk gets 477, and the SBC ends the call all the same: dialog, slot, relay session and
record are closed. There is no way around it, since SIP has no request the SBC could send without a connection. The number shown before a commit names these calls.
The same holds for a caller that is a TLS trunk known only by a name: the SBC opens a connection with a trunk's TLS profile only when the caller's address is in the configuration.

### When it goes wrong

- A damaged table would keep Kamailio from starting. Kamailio never reads what it wrote itself, only what `restore` wrote. A line that is not whole is left out; a file that is no table is set aside. How many calls were in it is not known then, and the
  journal, the alarm and the answer of the commit say so.
- If Kamailio does not come up on a restored state, the next start finds the mark that nobody confirmed. A start with another script (the files of before, put back after a commit
  that failed) tries the same calls again; the same script is started without them. A start that somebody ended before it was
  confirmed (a second commit) is not one that failed.
- If the service comes up and **ends by itself three times within 2 minutes**, the next start is without the calls, with the alarm: a call whose data makes it crash would otherwise be fed to it
  for ever. systemd itself gives up after 5 starts in 10 seconds.
- **A full or read-only `/run`** does not keep the service from starting. A table is replaced only by one that is written whole. When there is no room, the copy and what was set aside go first; then
  the calls are given up and empty tables are written; when not even they fit, the tables become links to a set without calls that is part of the image (`/usr/share/osbc/no-calls`).
  What is set aside is kept for an hour and up to 64 MB; no file above 256 MB is read or written. A copy is made only when there is twice its size free.
- `restore`, `confirm` and `watch` exclude each other with a lock, and `confirm` and `watch` empty only the tables of the start they saw.
- The files are the service's own; only its user and root read them. They hold SDP, with the keys of SRTP in it, so they are in memory only, in no backup, and **not in the support bundle**, which has only the numbers of the last restart.
  SELinux: the directory is made by systemd below `/run` for the unit; no rule of our own is needed for it in the image's policy ([to verify on an enforcing host](#to-check-on-a-machine-with-selinux-enforcing)).

### Memory

At the start a call takes shared memory three times: in the table that was read, in the answer to the query and in the dialog. Measured in a container with the names and SDP that carriers send:

| Calls | Saved | At most, during the start | Afterwards | Start |
|---|---|---|---|---|
| 6,000 plain | 8 MB | 186 MB (30 KB a call) | 68 MB | 5 s |
| 6,000 with SRTP, topology hiding behind two proxies, records, a recording, i3 logging and LoST | 24 MB | 434 MB (73 KB a call) | 143 MB | 15 s |

When the memory is full the service comes up all the same, but calls have lost their variables: a request in such a call is refused, and the call counts for the limits until a person ends it.
So `restore` works out what the calls need, brings back what fits into four fifths of `security.limits.shared_memory_mb`, and says how many it left out. The default of 256 MB has room for all of 6,000
plain calls and for about 2,800 of the largest. **An SBC that is to keep 6,000 of the largest calls needs 640 MB.** The memory is taken from the machine only when it is used; 4 GB, the smallest machine of
[SYSTEM-REQUIREMENTS.md](SYSTEM-REQUIREMENTS.md), has room for it (2.9 GB was the most in use with 256 MB, of which 154 MB were used).

When the license, or the limits of the trunks if every trunk has one, allow more calls than the memory brings back, the configuration has the warning `kept_calls_memory`, with the size to set
([CONFIG.md](CONFIG.md#warnings)). It counts 30 KB for a call and adds what is on: topology hiding 17, i3 logging 10, records 9, location 4, SRTP 2, recording 1; that is the 73 KB of the table, divided by what
each gives a call to remember. An unlimited license is taken for 6,000 calls, the most that was measured. The table above is from before the tables of an answered call (`up`, `live`, `src`, `age`) were made again at the start. Measured with them: 6,000 plain calls 196 MB at most and 99 MB afterwards; 6,000 of the largest, with 640 MB, 445 MB and 176 MB; with 256 MB, 2,851 of the largest came back, all 600 emergency calls among them.

### To check on a machine with SELinux enforcing

With calls up, once for `systemctl restart kamailio` and once for `kill -9` of its main process:

1. `getenforce` says `Enforcing`; `ls -dZ /run/osbc-calls` and `ls -lZ /run/osbc-calls`: owner `kamailio`, modes 0700 and 0600, one label for the folder and its files, also for those that Kamailio wrote itself.
2. `ps -eZ | grep -E 'kamailio|osbc-keepcalls'`: the domain of each.
3. `ausearch -m avc,user_avc -ts recent` (and once after `semodule -DB`, which shows the silent denials; `semodule -B` afterwards) names none of: `osbc-calls`, `osbc-keepcalls`, `kamailio_ctl`,
   `/usr/share/osbc/no-calls`, port 2223 (the relay), `/run/osbc-ha`.
4. `journalctl -u kamailio -u osbc-keepcalls`: "calls brought back (from: save)" after the restart and "(from: copy)" after the kill, with the right numbers, and no "calls were lost".
5. `cat /run/kamailio/osbc-calls.json` has the same numbers; `show alarms` has no `signalling.calls.lost` or `signalling.calls.uncopied`.
6. A change of the media relay in a commit: the journal shows the end of the wait before the relay stops, and `systemctl show rtpengine` is allowed to `osbc-keepcalls` (no denial for `systemctl` or `init_t`). When
   it is not, the start does not wait for the relay, and a relay that does not run counts as one that does not answer: its calls are not counted as without audio. `osbc-keepcalls watch` also needs port 2223 on this host.

## A pair

- **The active node restarts first, the standby after it.** The commit returns when the active node answers again with its calls. Only then, and only when the change does not wait for its
  confirmation, is the standby offered it. The other order would put a configuration on the standby that may still go back by itself. An upgrade keeps its own order, the standby first.
- **When the active node lost calls in its restart, the standby is not restarted**: it holds the only copies, and gives them back by itself when the nodes find each other again. A loss whose number is not known counts too.
  Calls that are back without their audio are not lost. The offer waits
  until the active node has about as many calls as before (2 or 5% may have ended), for a quarter of an hour at most. Meanwhile `signalling.calls.lost` and the state of the replication say why.
- If the standby does not come back from its restart, nothing waits for it: the active node carries the calls, and the pair's alarms name the standby.
- **A failover while the active node restarts for a commit:** the other node takes over with the calls and the configuration of before, and **the configuration of the node that is active wins**. It is
  offered to the first node, whose change ends there, also when it waited for its confirmation; it does not come back when that node is active again. The answer of the commit says
  so; the change is still in the history of the first node and has to be made again on the active one.
- **A switchover, a stop of the HA service or a stop of the host while this node waits for its calls:** the HA service does not wait for the signalling service. It gives the addresses away at once, and the other
  node takes the role within seconds, as without a wait. The signalling service ends its wait within a second of the other node being active (after 10 seconds when the HA service of this node was stopped,
  because nobody here hears the other node then; within about 5 seconds when the host stops) and restarts as the standby. The calls that were being set up are cut and get no answer from this node: its address
  is on the other one. A host that stops does not begin a wait at all. So the times do not add up: the HA service has 130 seconds for its stop, the signalling service 165, side by side.
- **A crash of the HA service** does not restart the signalling service, and a restart of the signalling service is no crash of the HA service: its note of a crash (`/run/osbc-ha`) is only its own. For the moment after
  a crash in which no node is active, a wait goes on; it ends when that lasts 10 seconds or the other node is active.
- A call that was cut while it rang still has a copy on the other node, which gives it back. It is dead, and it is counted against the license and the limits until a person ends it: nothing ends a call by
  its time. This is so without keeping calls as well.
- Two nodes on different releases: a node of the release before keeps nothing of its own and gets its calls from the peer, as before.

Measured with two nodes in containers, nine answered calls: the active node alone, the standby alone, one after the other, both at the same moment, both killed. In all five every request of either side
works afterwards, both nodes count each call once, and a second INVITE with a Call-ID in use gets 482.

## What a person is told

`GET /v1/config/impact`, the question of the console before `commit` and `rollback`, and the panel in the web interface say what the change does to the calls and how many there are now (up,
being set up, emergency calls, callers that may not be reached). The numbers refuse nothing; only a call to 911 that rings does ([below](#while-a-911-call-rings)). The answer of the commit says how many go on, could not be kept, and were cut.

While the service waits before its stop, the overview shows it as `stopping` and taking "emergency calls only", with its numbers, and there is no alarm. After 3 minutes in that state, or in the last steps of a start, `signalling.down` is raised.
The new calls that were refused are counted (`restart_refused`, [MONITORING.md](MONITORING.md)).

In the [console](CONSOLE.md) of the SBC, `config import`, `config rollback` and the changes of the network say the same, after the question and before the change, and what came of the calls at its end. `service restart
signalling` waits for the calls that are being set up like a commit. `service restart media` restarts the relay together with the signalling service (`osbc-relay-restart.service`), and each call goes on without its audio
until one side or a person ends it. Both say how many calls go on, were lost and were cut.

A commit has 30 minutes at most in the worst case (every step at its limit, forward and back again, and the two looks for a ringing 911 call); each part that waits for it waits a little longer (the service 31, the answer 32, `osbc-cli` 33 minutes).

## While a 911 call rings

A restart cuts a call that is still ringing: its transaction is gone. **A change of the configuration never does that to a call to 911 without a person saying so** (also a call with an emergency marker, and a PSAP's call back; a caller that only claims to be one is treated as one). Unanswered calls to anyone else are cut after the wait, as above.

- Before a change that restarts the signalling service is applied, the apply helper starts `osbc-restart-guard.service` (`osbc-keepcalls guard`). It waits for such a call as the drain does (60 seconds for each, 150 in all) and refuses no other call meanwhile.
- As the last thing before the restart it starts `osbc-restart-settle.service` (`osbc-keepcalls guard -settle`), which also waits for the other calls that ring, as the drain would (20 seconds). A 911 call that arrives in this wait still refuses the change. New calls are refused from 10 seconds into the wait, never one to 911, and only while no 911 call rings: as soon as one does, everyone is let in again. When the look ends with no 911 call ringing, the restart follows: new calls stay refused until the new service runs (3 minutes at most, when the restart does not come), and the stop waits for no other call again: those that still ring are answered 503 by it.
- A call that is found only by this last look is found after the network, the firewall and the sidecars were changed; they are put back. An automatic revert that runs into this waits twice as long before each further try (30 seconds, then 1, 2, 4 and at most 8 minutes), so that it does not restart sidecars every 30 seconds.
- **A restart that failed** is followed by a restart on the previous files. A service that still runs is not restarted so while a 911 call rings, or when that is not known: the files are put back and the service keeps what it loaded last. One that does not run is restarted. **Whenever the services may not run the installed files** (so also when that restart fails too, or the apply helper ends in the middle), this is noted (`/run/osbc-apply/services-stale`) and the alarm `config.services.stale` is raised. A restart that is under way raises no alarm; one that never ended (the apply helper was killed) raises it after 30 minutes, the longest an apply is given. **Nothing restarts them for that by itself**, because a restart of the media relay cuts the audio of answered calls: not the way back of an unconfirmed commit, not the settling of an interrupted change, not the start of a service, not a change that comes from the active node. A commit or a rollback by a person does (web interface, REST, CLI, or `config rollback`, `config import` and `backup restore` in the console), behind the same look for ringing 911 calls; where the media relay is one of them and calls are up, it asks for the audio phrase first, although no file of the relay changes ([HA-REPLICATION.md](HA-REPLICATION.md#actions-that-would-cut-audio)). The same version is enough (`config rollback VERSION` with the running version; the web page has no button for that one, so use the console or the CLI there). `service restart media` and `service restart signalling` in the console, the restart of an upgrade and a start of the machine clear the note for what they restart. A call that still waits for the location server has no dialog yet; only emergency calls wait there, and the look and the drain count them as such.
- When such a call still rings, **the commit is refused and nothing changes**: the API answers 409 `ringing_911`, and the candidate stays. An administrator forces it with the phrase `CUT THE RINGING 911 CALL`: `confirm_ringing` in the API, the question of `osbc-cli` and of the web interface, `anyway` in the console of the SBC. The audit record has `confirmed_911`. The same for a rollback.
- When the service does not answer and systemd does not say that it has no process (stopped, failed, or waiting to be started again), or the look fails, nobody knows whether such a call rings: the change is refused the same way ("it is not known"). On a host without systemd there is nothing that restarts a service, and nothing is asked.
- **A commit that was not confirmed, and the revert after an interrupted change, have nobody to ask.** They wait: nothing is changed, the alarm `config.revert.waits` is raised, and the revert is tried again every 30 seconds (longer apart after a late refusal, above) until the call is answered or ends. It is never given up for this, and no new call is refused meanwhile. While it waits the unconfirmed configuration stays in force and no other commit or rollback is taken; `config confirm` keeps it. While a try is looking for the call, the confirmation waits for it: 50 seconds at most, 15 when the network also has to be confirmed (the helper has the rest of the minute); after that the answer is "busy" (nothing was taken), and the try after that one is held off for 3 minutes, so give it again when the try in hand has ended (3 minutes at most). A change that did not come to its end has nothing to confirm: `network revert anyway` in the console of the SBC, with the phrase, ends its wait. On a busy center, or when the change itself is why 911 calls ring unanswered, this can be long: end or answer the call, or confirm and roll back with the phrase.
- **What it does not cover** (times not measured; each is expected to be well under a second): a 911 call that begins to ring between the last listing of the calls by the last look and the first one by the drain (the unit ends, `systemctl` starts the stop) is not refused: the drain gives it its 60 seconds and cuts it when it still rings then, with nobody asked. One that arrives after the drain's last listing, while the service goes down, is lost without an answer, as at every stop. Another new call that is admitted between the last look's last listing and its refusal is answered 503 by the drain. A change of the network that is taken back by its own timer (`osbc-apply hostnet-revert`) does not look. `service restart`, a restart of the host and an upgrade are not changes of the configuration and behave as before.

## What a commit still does to calls

- **A call that is still being set up** when the wait is over is cut, alone and in a pair.
- **A change that restarts the media relay** (`rtpengine`, its addresses) cuts the audio of the calls, and ends none of them: the parties hang up. One that restarts the MSRP relay or the recording client ends the text or the recordings.
- **A listening address or port that is closed**: its calls keep their audio, but the far side cannot reach the SBC there.
- **A change of the role in a pair** (the `ha` section).
- **Calls the shared memory has no room for** ([Memory](#memory)).
- A caller on TCP or TLS that does not listen at its Contact is not told of the end (above).
- A TLS trunk that is removed has no TLS profile any more: the SBC cannot open a connection to it, so it is told of the end only on one that it opens itself.
- Topology hiding switched off: the far side goes on sending to the address it was given; the SBC takes it, a strict peer might not like the change.

Other limits:

- When a call is cut because it rang too long, or the service is killed, its Call-ID is free again after the restart, as after any restart.
- A call that ended in the last seconds before a `kill -9` is counted for some seconds more, until it is ended a second time; its end can then have two records. When the relay was started again as well, nothing shows that it ended, and it stays until a person ends it.
- After `kill -9`: calls answered in the last 5 seconds, and all calls with audio when the relay is on another host, are lost.
- A record of a call that ended in the last second before the stop may not have been read yet by `osbc-cdr`, and is then missing (as before).
- The first restart after the upgrade from a release without this: the old service saves nothing. Drain or quiesce the node, as [UPGRADE.md](UPGRADE.md) does.
- If a node loses the active role in the very seconds in which it restarts, a call that ends on the other node in those seconds can stay on the first one as a copy until a person ends it.
