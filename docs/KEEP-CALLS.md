# Calls that survive a restart of the signalling service

Nearly every commit restarts Kamailio (it reads its script and most tables only when it starts). RTPEngine goes on, so the audio of the calls that are up goes
on. This document says what happens to their signalling, how they are kept, and what is still lost.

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
takes 37 KB of shared memory a call for a moment (6,000 calls: 252 of 256 MB).

## How it works

1. **Kamailio writes its answered calls when it ends** (`dialog`, `db_mode` 3) into `/run/osbc-calls`: a directory of the service's own user, mode 0700, **in
   memory** (`/run` is a tmpfs). A reboot empties it, which is right: the relay's sessions are gone too. Nothing of a caller reaches the disk, a backup or a support bundle.
2. **`osbc-keepcalls`** makes a copy of the calls in the same directory every 5 seconds while the service runs (seldom enough that it takes at most a twentieth of the time).
3. **Before Kamailio starts, `osbc-keepcalls restore`** (`ExecStartPre`) reads what there is and writes the tables Kamailio reads. It never fails the start:
   whatever it cannot use it sets aside, writes empty tables and says so (alarm `calls.restore`).
4. **Kamailio reads them before it opens a port.** The restored tables are read once: the next restore knows its own work and does not take it for a save.

### What is brought back

- From **a save of a clean end**: every answered call in it whose longest time is not over.
- From **the copy**, when there is no save (a kill): only a call whose session the media relay **on this host** still holds. A call that ended after the copy was made has no
  session any more, so it does not come back. A relay on another host, or a call without audio (MSRP alone), gives no such proof: those calls are not brought back after a kill.
- On **the standby of a pair**: nothing. Calls end while it is down, and only the active node knows; it sends the calls it has.
- A call that was not answered never comes back: its transaction is gone.

A save or a copy older than 2 minutes is not used: both sides have given up on what they sent meanwhile, and calls have ended unseen.

### What is made again from the calls

The other tables that belong to a call are not saved but made from the call's own data, so one rule holds for both sources: the slot (`calls`), the contacts of topology hiding
(`topo`), the list of the calls a rule records (`recq`), the call's identifiers for i3 logging (`i3call`), the registry of the calls that may be preempted. Counting: the license's number and
the calls of a capped trunk are the dialog's profiles; they are worked out for the configuration that starts, not the one that ended (a trunk that got a cap counts the calls it already has).

### When it goes wrong

- A damaged table would keep Kamailio from starting. Kamailio never reads what it wrote itself, only what `restore` wrote. A line that is not whole is left out; a file that is no table is set aside.
- If Kamailio still does not come up on a restored state, the next start finds the mark that nobody confirmed (`ExecStartPost` does) and starts without calls.
- More calls than the shared memory can load: the service is started with more for that run (`/run/osbc-calls/memory.env`).
- The files are root's or the service's; only the service's user and root read them. They hold SDP, with the keys of SRTP in it.

## What is still lost

- **A call that rings or is being set up** at the restart (alone and in a pair).
- **TCP and TLS connections**: a side that only waits on its old connection is not reached (the BYE to it gets 477), unless it listens at the address it gave. A trunk that the SBC connects to is reached.
- After `kill -9`: calls answered in the last 5 seconds, calls without audio, all calls when the relay is on another host.
- **A trunk or listening address that the commit removes**: its calls keep their audio, but the trunk's requests are refused as from a stranger.
- A change that restarts **the relay** ends the audio; one that restarts the MSRP relay or the recording client ends the text and the recordings.
- The first restart after the upgrade from a release without this: the old service saves nothing.
