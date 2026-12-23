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
- `ha.heartbeat.refused` is raised for a peer with another key or the same node id, and a fence that worked is in the log.

## Work Implemented
- `internal/ha`: the rules (`arbiter.go`), the record of the pair (`heard.go`), the takeover (`takeover.go`), the refused heartbeats (`refused.go`), the question to the controller without an order (ipmi, redfish, proxmox), the control socket (also for root, for the takeover only), the status file.
- `internal/ha/heard.go`: the record has a code for each path over its addresses (format v2; v1 counts after the first exchange), and takes out what is not so any more, also of another key. A heartbeat flag for a node that ends to start again on other addresses.
- `osbc-ha takeover`; `POST /v1/ha/takeover` (administrators, audited); `ha.takeover` in `GET /v1/overview`; Maintenance, Take over by hand.
- The alarm `ha.pair.unformed`; the texts of `ha.fence.hold`, `ha.heartbeat.refused`, `ha.peer.lost`, of the help for `ha.fence` and `ha.on_fence_failure`, and of the 503 answer of the switchover on a standby.
- After the safety review: the three fences say when their controller saw the peer on after the order; a pair that has formed no longer takes over against that; an old failure is not reported as a new result; the docs have the order for forming a pair (confirm on node 1 first), for a new key, and the way out when a controller wrongly says "on".
- `internal/ha/firstfence.go`: the longer wait, and the note of the active node in `/run/osbc-ha/last-active` (`osbc-ha run -active-note`).
- `internal/cfgstore/ownfence.go`: the refusal of a fence that names the node itself, in the store and not in the applier (the root helper only warns), so an old helper with a new service and the other way round are both safe.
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

Also: the integration tests (`TestRealRedfishServiceIsFenced` now also asks without an order), and a security review of the change.
