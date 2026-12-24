# What the other node knows of a call, and the end of a call at the cap on its length

## Description

Kamailio copies the variables of a dialog to the other node of a pair once, when the INVITE goes out. What the script learned later stayed on one node. After a takeover:

1. A call that a list, a parallel rule or an alternate address had moved was held with the trunk of its INVITE: the caller's BYE went to the wrong address, and the BYE and re-INVITE of the trunk that had the call were refused with 403. (With an alternate address of the same trunk only the caller's side failed: the addresses of a trunk are always believed.)
2. A trunk known by its host name, with no `sources`, was not believed: its BYE and re-INVITE were refused with 403.
3. The media session of a late-offer call was left in the relay when the caller hung up. (Not when the trunk or the SBC ended the call.)

And with or without a takeover:

4. At `max_call_seconds` the SBC dropped the call and sent no BYE to either end. Nothing in the history or the documents gives a reason; the roadmap had it as a gap.

## Acceptance Criteria

- After a takeover the caller and the trunk that has the call can send a re-INVITE and a BYE, whichever way the call came to that trunk.
- The media session of a late-offer call is released by the node on which the call ends.
- Both ends of a regular call get a BYE at the cap, from the node that has the addresses and from no other, also after a takeover. The record says `max_duration`.
- At the cap the standby neither ends the call nor writes a record; a node that takes over after the limit passed ends the call at once.
- An emergency call is treated at the cap as before, and the documents say how.
- With a partner of the release before nothing gets worse.

## Work Implemented

- `internal/render/callstate.go`: one table, `up`, written once at the answer with what the other node lacks, copied, and read into the dialog by a node that did not see the answer, before it judges a request of the call and before the end of the dialog.
- The entry runs out at the cap, and that ends the call. Only the active node acts (`/run/osbc-ha/status.json`): the standby keeps the calls that got there for five minutes and acts if it takes over. The timer of the dialog module, which both nodes have, comes 4 minutes later and ends only what nobody ended. The dialog module's `timeout_bye` is not used: it is not copied to the other node, and the first of the two timers to fire would silence the other node.
- The standby sends no BYE: the role is read from `/run/osbc-ha/status.json`. A role that cannot be read does not stop the BYEs.
- The names that the peers give for themselves (table `dnspeer`, from the change for DNS outages) are copied too, and put into the DNS cache of the other node (`route[PEER_TAKE]`): without it the node that took a call over could send no BYE of its own to a side whose `Contact` or `Record-Route` is a host name.
- Calls to an emergency number, with an emergency marker, and PSAP call backs get no BYE at the cap; a warning is logged.
- The registry of preemption stays right for a call that moved to another trunk (its place is in the entry).
- `rtimer.so` is now loaded in every configuration.
- Documents: HA-REPLICATION, CDR, CONFIG, EMERGENCY, ROADMAP, the help of `timers.max_call_seconds`.

## Testing Needed

Done: unit tests; tests with two real Kamailios for each point, seen to fail before the change (the relay sessions of the second node were made by the test, because the containers have no store for them).

In the lab:

- A switchover and a power cut with calls up through a routing list, a parallel rule, an alternate address and a trunk known by its name: BYE and re-INVITE from both sides, no 403, the relay empty afterwards.
- The same with a TLS trunk (not covered by the tests).
- `max_call_seconds` at 3600: a regular call gets a BYE on both legs at 3595 s, from the active node only; again after a switchover. Kamailio must be able to read `/run/osbc-ha/status.json` under SELinux.
- Memory and messages of `up` at 6,000 calls.
- A rolling upgrade with calls up.

Open, for the owner: an emergency call is cut at the cap and its ends are not told. Options: no cap for emergency calls; a BYE at the cap; a longer cap of their own with an alarm before it.
