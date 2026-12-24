# HA: taking over by hand, and no power off of a peer that was never heard

## Description
Two gaps of the active/standby pair, both decided by the owner on 2026-12-23:

- When the active node died and nothing could confirm that it was off (`on_fence_failure: hold` with no fence, or a fence whose controller died with its node), the standby never became active. No person could change that, although the help text said so. Now an administrator can take over by hand.
- A node that started and did not hear its peer powered it off after 3 to 6 seconds, also a healthy peer that was still being set up or had another key. Now a node powers off only a peer that it has heard once.

Decided after the first review, the same day:

- With `promote`, a node took over from a peer it had never heard. Now it waits for a person in that case too.
- Two nodes that start together and do not hear each other could power each other off when the power off takes some seconds. Now node 2 leaves node 1 the time of a whole fence.

Decided after the second review, the same day:

- "Heard once" was kept for the key and the machine behind the fence, not for the addresses. After a wrong address of the peer was typed, a node still counted its pair as formed, heard nobody, and powered the healthy peer off. Now contact is proven again after a change of the addresses.

Decided after the third review, the same day:

- A node that crashed while one path had new addresses pending came back on them without a word. Its peer could later power it off, also as the active node. Now it says so after its start.
- When neither node was active, both paths went and both gateways came back within about 3 s, both nodes could become active. Now a node takes the role over a standby only on a word that is newer than its own gateway.

Decided after the fourth review, the same day:

- A peer that said, while a fence was logging in to the controller, that it goes to other addresses was still powered off. Now the order is not given.
- A power off that was confirmed was forgotten when the peer had spoken meanwhile: node 1 was off, node 2 waited for a person, nobody was active. Now the controller is asked once more, and "off" is enough. No second order is given.
- After a hand-over with the gateways lost on both nodes and the paths cut, two nodes could become active (108 of 1500 simulated cases). Now a node also takes a hand-over only on a word that is newer than its own gateway, and does not go by the last word of a peer that has just gone silent (0 of 6000).

Decided after the lab run, the same day:

- `osbc-ha` starts again faster after a crash. The rule of the fence and the rule that a heartbeat of a new process counts only when it echoes stay as they are.

Decided after the review of the faster start, the same day:

- A node 1 that crashed as the standby said for 6 s that it hands over, although it had no role. A switchover to it in that time left both nodes active for up to 0.8 s, and for 39 s when the paths were cut at that moment. Now a node that has heard its peer as the active node has nothing to hand over.
- One node runs alone, its peer has no power and the controller of the peer gives no answer, and a person has confirmed that it is off. When the HA service then crashed, nobody was active until a person came again. **The owner: remember it.** Now the confirmation outlives a crash of the service. What the owner accepts: the peer is switched on in just that moment while both heartbeat paths are broken. Then both nodes can be active.
- A crash loop on a standby is slowed down, and a dead time that a crash outlasts is a warning before the commit, not a refusal.

The rules and their reasons are in `docs/HA-REPLICATION.md` ("Forming a pair, and taking over by hand"); the steps are in `docs/OPERATIONS.md`.

## Acceptance Criteria
- A standby that waits becomes active after a person typed `THE OTHER NODE IS POWERED OFF`, from the web interface, the API, the CLI, or as root on the host. `on_fence_failure` stays as it is.
- It is refused while the other node shows any sign of life, on a quiesced node, without the gateway, and right after a start. One heartbeat in the dead time after the request ends it.
- A fence that is there is tried first. For a peer that was never heard its controller is only asked. **"On" ends the takeover in both cases**, and the next statement counts only after another try. The statement counts when no usable power state could be read.
- The command on the host and the page do not show the end of an earlier takeover as the result of a new one.
- No peer is powered off, and no role is taken by itself, before the two nodes have heard each other with this key on **both** heartbeat paths, with the addresses these have now. A change of an address of `ha.link` or `ha.second` starts that again for the path; the same addresses written in another way do not. A path that was proven and breaks stays proven.
- In the time in which only one node has the new addresses neither powers the other off, whichever service starts again. After the first exchange on them the pair takes over by itself again. The alarm, the overview, the dashboard and the Maintenance page name the path.
- No peer is powered off before the two nodes have heard each other once with this key. That is remembered across restarts. The alarm `ha.pair.unformed` says why the node waits, and the way out.
- After a power failure of the whole site, a node that knows its pair fences the dead one and becomes active by itself, as before.
- An existing pair keeps automatic failover at the upgrade, once the nodes have heard each other (about a second).
- When the other node comes back there is one active node.
- A pair that has formed stays formed when its fence is removed; a fence that is added or changed is not used before the nodes have heard each other again.
- A commit (or a rollback by a person) that brings a fence of the node itself is refused, when the machine says its UUID; when it does not within 3 seconds, the answer says that the fence could not be checked and that the test of "Form a pair" is needed (web interface, CLI, API, and `fence=not_checked` in the audit record). A node that runs with such a fence already is not stopped: other changes, the way back of an unconfirmed commit, the recovery, the reapply and what the active node sends go on, with a warning in the journal.
- With no fence and `promote`, a node whose peer was never heard raises `ha.pair.unformed` and waits; a pair that has formed takes over by itself, also after a restart.
- After a start in which node 1 is not heard, node 2 with a fence waits twice the dead time plus the limit of the fence (51 s by default), counted while the gateway answers. A takeover by hand that the controller ends with "on" does not end the wait. Not when node 1 was heard, not without a fence, not after a statement of a person, and not when only the service of an active node 2 started again.
- While a fence runs, a peer that says that it goes to other addresses is not powered off. After a power off that was confirmed the standby becomes active, also when the peer spoke in between, with one order in all.
- A planned stop of the active node leaves one active node, also when the gateway of the standby went or came back a moment before.
- A node whose HA service crashed once is not powered off, with the default times and with every pair of times where `dead_ms` less four times `heartbeat_ms` is 800 or more. Nobody has the service address for about a second at most.
- A service that crashes again and again on the active node loses the role to the other node; it does not leave the pair without an active node. `ha.service.crashed` says how often. No number of crashes makes systemd give up.
- A node 1 that crashed as the standby does not offer its role. A switchover to a standby that has just crashed never leaves two active nodes.
- A node that runs alone and whose peer was confirmed off, by its controller or by a person, is active again some seconds after a crash of its HA service. The controller is asked first, without an order: "on" ends it, "off" is a new confirmation, no answer leaves the old one. An "off" counts as of the moment of the question, and not at all when the other node gave a sign of life since.
- The confirmation is gone at any sign of life of the peer on any path, when the controller says "on", when a standby is quiesced, at a planned stop of the service and at a start of the machine. It does not count when the note is damaged, from another start, older than a minute (counted since the start of the machine, so that setting the clock changes nothing), after a crash note that is damaged, or for another key, address, node or machine behind the fence, nor when others than root and `osbc-ha` could write it. Then the node waits for a person.
- A note of the crashes that cannot be read or written counts as a crash, and the journal says why. One that is only missing does not. A stop that was asked for is no crash, also when it ends with an error or runs out of time.
- After ten crashes within ten minutes a standby whose peer was last heard as active waits 2 s before each start. No other node waits.
- With `dead_ms` less four times `heartbeat_ms` below 800, also by the defaults, the API, the CLI and the web interface show the warning `ha_dead_time_short` before the commit, with the value to set. The commit is not refused.
- The alarms and the guide name the way to start the HA service again on the console of an appliance, and as root on a host without it.
- `ha.heartbeat.refused` is raised for a peer with another key or the same node id, and a fence that worked is in the log.

## Work Implemented
- `internal/ha`: the rules (`arbiter.go`), the record of the pair (`heard.go`), the takeover (`takeover.go`), the refused heartbeats (`refused.go`), the question to the controller without an order (ipmi, redfish, proxmox), the control socket (also for root, for the takeover only), the status file.
- `internal/ha/heard.go`: the record has a code for each path over its addresses (format v2; v1 counts after the first exchange), and takes out what is not so any more, also of another key. A heartbeat flag for a node that ends to start again on other addresses.
- `osbc-ha takeover`; `POST /v1/ha/takeover` (administrators, audited); `ha.takeover` in `GET /v1/overview`; Maintenance, Take over by hand.
- The alarm `ha.pair.unformed`; the texts of `ha.fence.hold`, `ha.heartbeat.refused`, `ha.peer.lost`, of the help for `ha.fence` and `ha.on_fence_failure`, and of the 503 answer of the switchover on a standby.
- After the safety review: the three fences say when their controller saw the peer on after the order; a pair that has formed no longer takes over against that; an old failure is not reported as a new result; the docs have the order for forming a pair (confirm on node 1 first), for a new key, and the way out when a controller wrongly says "on".
- `internal/ha/firstfence.go`: the longer wait, and the note of the active node in `/run/osbc-ha/last-active` (`osbc-ha run -active-note`).
- `internal/cfgstore/ownfence.go`: the refusal of a fence that names the node itself, in the store and not in the applier (the root helper only warns), so an old helper with a new service and the other way round are both safe.
- `packaging/sbc/osbc-ha.service`: `RestartSec=200ms`, `StartLimitIntervalSec=0`. `internal/ha/crash.go`: the note `/run/osbc-ha/crashes` (`osbc-ha run -crash-note`), node 1 that leaves the role to node 2 after a crash, the alarm `ha.service.crashed`. `cmd/osbc-ha`: 2 s before the next try when the service cannot start.
- `internal/ha/peeroff.go`: the note `/run/osbc-ha/peer-off` (`osbc-ha run -peer-off-note`), sealed with the key of the pair, written again every 2 s while the peer is known to be off. `internal/ha/crash.go`: what a note that cannot be used means, and the wait in a loop of the standby. `internal/ha/node.go`: a node that heard its peer as active does not hand over.
- `internal/config`: the warning `ha_dead_time_short`, in the list that the API, the CLI, the web interface and `osbc-render` show.
- Tests: a lone node that crashes at random moments (594 crashes), with a controller that answers, says nothing or says "on"; a switchover at each moment after a crash of the standby; each end of the confirmation by itself; the two notes through the real service and the real program.
- Tests: the times of the unit against the default times; two real nodes on a clock of 10 ms with a crash at each moment of the interval, on either node, with and without a new address, fence or none, `hold` and `promote`; crash loops with lives of 0.05 to 8 s; the shortest times allowed.
- Tests: a power failure of the site with cut paths, both nodes really side by side, with slow power offs, late gateways and late starts (the numbers are in `docs/HA-REPLICATION.md`, known limits).
- Tests: every combination of the inputs of the rules; two real nodes under simulated time with random faults, restarts, key changes and takeovers; two real services over loopback; the record, the socket, the API, the CLI, the command on the host and the page.

## Testing Needed
On the lab pair, with no calls that matter:

1. **Upgrade.** Upgrade both nodes one after the other while both run. Expect `/var/lib/osbc-ha/peer-heard` on both, and no `ha.pair.unformed`.
2. **Fence as before.** Cut the power of the active node. Expect the standby active within seconds and "is powered off: its controller confirms it" in its journal.
3. **No fence, hold.** Remove `fence` on both, cut the power of the active node. Expect `ha.fence.hold`, no takeover, and the panel on the Maintenance page of the standby. Type the words. Expect it active after about 4 seconds, calls through it, and `ha.takeover` in the audit log.
4. **The other node returns.** Switch it on. Expect it to be the standby, and the active node unchanged.
5. **Dead controller.** With `fence` set, block the controller's address on the standby and cut the power of the active node. Expect `ha.fence.failed`, then a takeover by hand after one more try of the fence (up to 45 seconds).
6. **The power off has no effect.** With a controller (or an emulator) that takes the order, does nothing and says "on": cut both heartbeat paths while both nodes run, and take over by hand on the standby. Expect it to stay the standby, and "says that it is powered on". Then remove `ha.fence` on the standby, **really switch the active node off**, wait 40 seconds, and take over. Expect it active.
7. **It still runs.** With both nodes healthy, `osbc-ha takeover` on the standby must be refused ("is heard").
8. **The host command alone.** Repeat 3 with `osbc-api` stopped on the standby, with `osbc-ha takeover` as root.
9. **A new key on one node.** Remove `fence` on both nodes first (docs/OPERATIONS.md, "Change the key of a pair"). Put another key on the standby and start its `osbc-ha` again. Expect `ha.pair.unformed` there, and `ha.heartbeat.refused` on both within a minute. Put the key back, see both online, and add `fence` again.
10. **Power failure of the site.** Cut both nodes, start only one. Expect it to fence the other and become active by itself.
11. **Both start, both paths cut.** Pull both heartbeat paths, switch both nodes on together. Expect node 1 to power node 2 off, and never both off.
12. **Node 2 alone after a power failure.** Start only node 2. Expect `ha.peer.lost` with "waits 51s", and node 2 active after that and its fence.
13. **The service of an active node 2.** With node 1 off and node 2 active: `systemctl restart osbc-ha` on node 2. Expect it active again after about 6 seconds and its fence, not 51. Look for `/run/osbc-ha/last-active`.
14. **The gateway is late.** As 11, with the switch of the gateway off, and switch it on after a minute. Expect the same.
15. **The power-off in both directions**, as docs/OPERATIONS.md, "Form a pair", step 7 says. Then put the node's own UUID into `ha.fence.system_uuid`: the commit must be refused. On two cloned VMs with one UUID that run with a fence from before: change a trunk, and let a commit with a time to confirm run out. Expect both to work.
16. **Remove the fence, start again.** On a pair that has formed, remove `ha.fence` on the standby: no `ha.pair.unformed`.
17. **Node 1 alone, `promote`, no fence, never paired.** Expect `ha.pair.unformed` and no takeover, then a takeover by hand, then node 2 joins as the standby.
18. **A new address, the right way.** docs/OPERATIONS.md, "Change the addresses the pair talks over", for the link and then for the second path. Expect `ha.pair.unformed` on both nodes in between, gone a few seconds after the second node took the address, and no power off. Then cut the power of the active node: the other takes over by itself.
19. **A wrong address.** Give the standby a wrong `ha.link.peer`, and pull the cable of the second path. Expect no power off on either node, also after `systemctl restart osbc-ha` on each, and the path named on the dashboard. Put both right: the alarm goes.
20. **It dies in between.** As 18, and cut the power of the active node before it has the new address. Expect `ha.pair.unformed` and no takeover, then a takeover by hand (the controller is asked and says "off").
21. **One path is down for long.** With a pair that has formed, pull the second path, start `osbc-ha` of the standby again, and cut the power of the active node. Expect the fence and a takeover by itself.
22. **A crash on a new address.** Commit a new `ha.link` address on the active node, and `kill -9` its `osbc-ha` before it hands over. Wait a minute, then pull the second path. Expect `ha.pair.unformed` on the other node, and no power off.
23. **Neither active, paths and gateways.** With no fence and `hold`: take the gateway away from both nodes, start both, pull both paths, and give the gateway back to both within 2 seconds. Expect never two active nodes. If there is none: `ha.fence.hold` on both, and a takeover by hand works.
24. **A full disk.** Fill the file system of `/var/lib/osbc-ha`, and restart the peer on a new address. Expect the file `peer-heard` gone or written new, and no power off after a restart of `osbc-ha` on this node.
25. **It comes back while it is powered off.** With a controller that takes some seconds to switch off (a graceful shutdown): stop the `osbc-ha` process of the active node with `kill -STOP`, wait until the controller has the order, and reboot the node at once with a new `ha.link` address pending. Expect it off, the standby active, and one power off in the log of the controller.
26. **A planned stop with a gateway that has just come back.** Take the gateway away from the standby, give it back, and within a second `systemctl stop osbc-ha` on the active node. Expect the standby active within about 2 seconds, and no power off.
27. **A new disk with a path down.** Pull the second path, delete `/var/lib/osbc-ha/peer-heard` on the standby and restart its `osbc-ha`. Expect `ha.pair.unformed` on **both** nodes with the second path named. Plug it in: the alarm goes on both within a few seconds.
28. **A crash of a node that runs alone.** With node 1 active: cut the power of node 2 and block its controller. `kill -9` the `osbc-ha` of node 1. Expect it to wait for a person: nobody had confirmed that node 2 is off (see "Still open"). Take over by hand. `kill -9` again. Expect it active by itself within about 15 seconds (3 without a fence). The same with node 2 as the lone node.
29. **What ends the confirmation.** After 28: `systemctl restart osbc-ha`, and in another run a restart of the machine. Expect `/run/osbc-ha/peer-off` gone and the node to wait for a person each time. Then switch the other node on with the paths up: the file is gone within a second, and it joins as the standby.
30. **The controller says "on".** As 28, with the controller reachable again and the other node on with both paths cut, and `kill -9`. Expect no takeover on what was confirmed before.
31. **A switchover to a standby that has just crashed.** `kill -9` the `osbc-ha` of node 1 as the standby, and ask for a switchover within 3 seconds, some times. Expect never two active nodes.
32. **A loop on the standby.** Kill its `osbc-ha` every 0.3 s for two minutes. Expect starts every 2 to 3 s after the tenth, and the active node unchanged.
33. **The warning.** Set `ha.heartbeat_ms` 200 without a `dead_ms`. Expect the warning at Review and commit and at `commit` in the CLI.

Also: the integration tests (`TestRealRedfishServiceIsFenced` now also asks without an order), and a security review of the change.

## Lab results, first round

Run on 2026-12-23 from 17:30 to 19:13 local time on sbc-1 (172.0.0.121, node 1) and sbc-2 (172.0.0.122, node 2): management address 172.0.0.124, service address 10.99.2.10, heartbeats every 500 ms, dead time 3 s, `hold`, fence over IPMI. Package osbc-1.3.0-1, a test build of the combined tree at 74385340 (failover at 7322cc35). A watcher asked each node five times a second who has the service address: **never both** in the whole run. "Nobody" is the time without the service address.

| # | Result | What happened |
|---|---|---|
| 1 | Pass | Each node took 36 s, the other one carried the role. `peer-heard` on both, no `ha.pair.unformed`. Nobody: 0.8 s at the switchover between the two upgrades |
| 2 | Pass | Fence confirmed, standby active. Nobody: 8.3 s, most of it the controller |
| 3 | Pass | 35 s without a takeover, `ha.fence.hold`; active 3.8 s after the request, 20 of 20 calls, `ha.takeover` in the audit log. Asked through the API, the panel of the page was not looked at |
| 4 | Pass | Back as the standby in about 18 s, active node unchanged (every time a node was switched on again) |
| 5 | Pass | Controller blocked with nft: `ha.fence.failed` after about 3 s, no takeover, by hand 3.8 s after the request |
| 6 | Pass | Imitated: `ipmitool` of the standby took the power off and did nothing. Takeover refused with "says that it is powered on". With the fence removed and the node really off: active 3.7 s after the request |
| 7 | Pass | Refused by the API and by the command ("is heard") |
| 8 | Pass | Active in about 4 s, 20 of 20 calls. With `osbc-api` stopped the request is in the journal of `osbc-ha`, not in the audit log |
| 9 | Pass | `ha.pair.unformed` after 3 s, `ha.heartbeat.refused` on both after 28 s; healthy 6 s after the key was back |
| 10 | Pass | Node 1 active 20 s after its start, with its fence |
| 11 | Pass | Cut with nft from the start of the machine. Node 1 powered node 2 off and was active. Nobody: 32 s, the start included |
| 12 | Pass | "waits 51s", then its fence; active 69 s after its start. A first try did not count: node 2 had no fence because of a fault in the test script |
| 13 | Pass | Active again about 15 s after the restart was asked (the stop, about 6 s, the fence), not 51 s |
| 14 | Pass | A minute without the gateway: both stayed on. 15 s after it was back, node 1 had powered node 2 off |
| 15 | In part | Power off in both directions (2, 18, 21), and a node's own UUID is refused on both. **Not done:** two cloned VMs with one UUID |
| 16 | Pass | 45 s, no `ha.pair.unformed` |
| 17 | Pass | 75 s without a takeover, by hand 3.8 s after the request, node 2 joined as the standby |
| 18 | Pass | Link and second path (a second address on the management interface). `ha.pair.unformed` on both in between, gone about 10 s after the hand-over, which came 2 to 120 s after the commit. Then the active node was switched off: takeover by itself, nobody for 7.6 s |
| 19 | Pass | No power off, also after a restart of each service. A restart of the active node's service there leaves no active node until a path is back, as documented (83 s here) |
| 20 | Pass | No takeover in 60 s, by hand 5.5 s after the request |
| 21 | Pass | Fence and takeover by itself. Nobody: 8.3 s |
| 22 | **Fail** | The crashed node was powered off in 3 of 3 runs, see below |
| 23 | Pass | Neither became active, `ha.fence.hold` on both, by hand 3.7 s after the request with the other node really off |
| 24 | Pass | Imitated with a small file system of its own, filled up. The record was deleted, no power off. With no room at its start, `osbc-ha` does not start |
| 25 | Pass | One order, confirmed after 6.4 s, the node stayed off. The node was not up again within that time, so "heard again during the power off" was not reached |
| 26 | Pass | Two runs: nobody for 0.7 and 0.9 s, no power off |
| 27 | Pass | Alarm on both after 3.4 s with the second path named, gone 3.8 s after it was plugged in |

### Found

1. **Test 22: a crash of `osbc-ha` on the active node often ends in its power off.** Also with no change of an address: 2 of 3 runs. The other node takes over properly (nobody for 7 to 10 s), but a node that was coming back is switched off. `RestartSec=2s`, the start and the first heartbeat, which is refused because it does not echo yet, take about as long as the dead time of 3 s. With `RestartSec=1s` as an experiment (removed again): 0 of 4. Both parts are on main already. When the script started the service again at once instead of waiting for systemd, the test passed; that run does not count. Fixed after this round with a faster start; see the second round.
2. **An address change can stop half way.** If the standby restarts, or was away, between the two commits, the active node keeps its old address: the replication uses the link, so it never learns that the standby holds the configuration (seen twice). `ha.settings.pending` comes after 5 minutes and its way out works: the HA service again on the standby, and then on the active node. The alarm and docs/OPERATIONS.md now say it with the command of the console too (`service restart ha`), so that nobody has to be root.

### Limits of the run

- Cables, gateway and controller were cut with nft on the nodes, not at a switch.
- The medium has no `-test` mark, because release 1.1.0 does not know the field; the build says that it is a test release. sbc-2 did not trust the throwaway key of the medium, so its public half was added there as `lab2.pub`.
- Calls ran for 12 minutes across test 1, 2, 4 and part of 18. 1403 were made, 1359 answered, 44 not. The 71 "failed" of the report are these 44 and 27 answered calls whose end (BYE) got no answer; the generator counts those as failed too, so the two numbers must not be added.
  - 27: the SBC no longer knew the call. The likely cause is the change of the link address in test 18, see the second round.
  - 38 of the 44, all with a 500: the generator refused them itself. Its receiving side never saw the end of those 27 calls, kept them up, and takes no more than 24 at a time. It counts the same 38 as "more calls at the trunk than twice the target".
  - 6 of the 44, with a 503: refused by the SBC.

At the end: both nodes on osbc-1.3.0-1, the configuration equal to the one before, fence set on both, one active node, no alarm but the notice of the last failover (`ha.failover`), 30 of 30 calls.

## Lab results, second round: a faster start after a crash

Run on 2026-12-23 from 19:35 to 21:04 on the same pair, with osbc-1.3.1-1 (the tree of the first round with 534afeea). The watcher ran again: **never two nodes with the service address** (about 22000 samples of each node; an overlap would be a time in which both had it before and after).

| What | Result |
|---|---|
| `kill -9` of `osbc-ha` on the active node, at 12 different moments, 6 on each node | 12 of 12: no power off, the other node active, nobody for 0.4 to 1.1 s |
| The same on the standby, 4 times | 4 of 4: no power off, the role did not move, no gap |
| Test 22 as written | 6 of 6 (and one more before the script was changed): no power off, `ha.pair.unformed` on the other node, no power off with the second path pulled for 60 s |
| Crash loop of 40 s on the active node, lives of 0.3, 1 and 4 s, on each node | 6 of 6: the other node has the role after the first crash (nobody for 0.4 to 1.0 s) and keeps it, no power off. Up to 53 crashes in 40 s, 2 to 22 % of the processor (tests included), the journal did not grow by more than 13 MB |
| The same with a life of 0.05 s, too short to be heard | Node 1: powered off after the dead time, node 2 active, nobody for 9.1 s, as documented. Node 2: heard all the same, 78 crashes, node 1 active after 0.6 s, no power off, 28 % of the processor |
| Crash loop on the standby, life of 1 s, twice | The active node stays, no gap |
| The key taken away on the standby: a service that cannot start | A try about every 2.8 s, the pair unchanged, healthy 2 s after the key was back |
| Test 2, twice | Pass. Nobody: 9.1 and 8.7 s |
| Test 12 and 13 | Pass. 51 s and its fence; active again 15 s after the restart was asked |
| Test 18, link and second path (there and back) | Pass, 3 changes: the hand-over 3 to 47 s after the commit, healthy 7 s later, nobody for 0.5 to 0.8 s. A first try stopped half way, see below |
| Test 21 | Pass. Nobody: 9.7 s |
| Test 26, twice | Pass, no power off. Nobody: 1.2 s, and less than 0.2 s |

**The change that stopped half way** came up 8 times: after each run of test 22, where the standby crashes between the two commits, and once in test 18, where node 1 had started only 13 s before the first commit and the active node did not know yet that it holds the configuration. The way out of docs/OPERATIONS.md worked each time, in 12 to 14 s. The guide now also says to wait two minutes after a start.

### Calls, one event at a time

2 calls a second of 5 s each, for 60 s, the event after 20 s:

| Event | Made | Answered | What failed |
|---|---|---|---|
| none | 120 | 120 | nothing |
| switchover | 120 | 120 | nothing; nobody for 0.5 s |
| crash of `osbc-ha` on node 2 | 119 | 118 | 1 call: set up while the address moved, never answered in time; nobody for 0.6 s |
| crash of `osbc-ha` on node 1 | 120 | 120 | nothing; nobody for 1.0 s |
| power off of node 2 | 107 | 107 | nothing; nobody for 6.1 s |
| power off of node 1 | 109 | 109 | nothing; nobody for 5.9 s |
| change of the link address on both nodes (170 s) | 340 | 338 | 2 refused (503), 9 that could not be ended |
| the same, back | 338 | 335 | 3 refused (503), 8 that could not be ended |

After a power off fewer calls were made because the generator keeps at most 12 up, and those that wait for the new node hold it back; the audio of the calls that were up has a gap of that length.

**A change of the link address costs the calls that are up on the active node.** Its commit restarts the signalling service there, which then no longer knows them. That is so on main too. The guide now says to do it in a quiet hour.

### What a crash does

- The addresses stay on the interface while the process is away. The new process takes them off first and is a standby, so the role and the address move to the other node: a gap of about a second at most. The calls that were up go on through the other node.
- Why it does not keep the role: a process that has just started does not know what its peer did meanwhile. To keep the address on its own word would be a way to two active nodes.

### Decisions, and why

- **200 ms.** The peer counts from a heartbeat that was sent up to two intervals before the crash, and the new process has proved a round trip up to two intervals after its first heartbeat. With 500 ms and 3 s that leaves 1 s. Measured: systemd's timer is up to 0.25 s late, start to first heartbeat 0.26 s (0.35 s is counted). 200 ms gives 0.8 s in the worst case.
- **The shortest times allowed cannot be met** (100 ms and 600 ms leave 0.2 s, less than a start takes, with any `RestartSec`). There a crash can still end in a power off, and the other node takes over, as before. docs/CONFIG.md has the rule for `dead_ms`.
- **No limit of starts.** With 200 ms, systemd's 5 starts in 10 s would be reached by a short series of crashes, and the node would have no HA service until a person came.
- **A crash loop on the active node.** The faster start alone made it worse: node 2 waits for a node 1 that it hears as a standby, so with a node 1 that crashed again and again nobody was active, for as long as it lasted (seen in the simulation). Now node 1 leaves the role to node 2 after a crash. A service that lives too short to be heard is powered off after the dead time.
- **Exit status 75** (new settings) uses the same short wait and is no crash. **A stop by a person** is no crash and starts nothing. **A failed condition** (the firewall) starts nothing, as before.
- **A full disk, a missing key, an address that is not there:** the service ends with an error of its own soon after its start, and waits 2 s first. The load of the loop is then as before.

### Follow-ups, not built

- **The active node could learn over the second path that the standby holds a change of the link address.** The heartbeats are authenticated and run on both paths. The standby could put the SHA-256 of the shared configuration that it runs into them, and the active node could take that as the acknowledgement that the replication over the link cannot bring. It must be the sum of the running configuration, not of one that waits for its confirmation, and it needs a new version of the heartbeat that an older peer accepts. With that, a change that stopped half way ends by itself.
- **Texts for the merge of the console** (feat/osbc-console). These still name root, `journalctl` or a command on the host, and should name the command of the console: the alarms `ha.fence.hold` and `ha.pair.unformed` (`internal/alarm/alarm.go`, `docs/ALARMS.md`), `internal/ha/takeover.go` (`byHand`, the end of a takeover that ran out of time), `internal/api/switchover.go` (two answers), `internal/config/schema_docs.go` (help of `ha.fence` and `ha.on_fence_failure`), `cmd/osbc-ha/main.go` (end of `osbc-ha takeover`), `docs/API.md` (`POST /v1/ha/takeover`), `docs/CONFIG.md` (`on_fence_failure` and the tests of the fence), `docs/HA-REPLICATION.md` (Taking over by hand), `docs/OPERATIONS.md` (Form a pair step 1, Change the key step 2, Take over by hand step 4 and the table after it). `service restart ha` is named already in `ha.settings.pending`, `ha.pair.unformed` and docs/OPERATIONS.md; the command must keep that name.

### Still open

- **A lone active node whose peer nobody confirmed off.** When the peer of an active node dies, the active node asks no controller and no person: it has no reason to. If its HA service then crashes and the controller of the peer gives no answer, there is nothing to remember, and it waits for a person once. After that takeover it remembers. A takeover by hand cannot be asked for in advance, because it is refused on an active node. With a controller that answers, the node is active again by itself after about 3 s.
- Tests 28 to 33 were not run in the lab yet.
- **Test 15, second half:** two cloned VMs with one UUID were not tried, because the lab has no such pair.
- `ha.service.crashed` says "20 times" in a long loop on the build of the lab; 86562ae3 makes that "at least 20 times" and is not on the nodes.
