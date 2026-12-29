# Calls survive a restart of the signalling service

## Description

Nearly every commit restarts Kamailio. Until now the calls that were up lost their signalling: the BYE got 404, the other side was never told, the call detail record and the recording were not closed, limits counted wrong, and a new INVITE with the same Call-ID could take over the media. On a pair the same happened when both nodes restarted close together. [KEEP-CALLS.md](../KEEP-CALLS.md) has the measurements before the change, the ways that were compared and the design.

## Acceptance Criteria

- A call that is up goes on after a commit, a rollback, a commit that goes back by itself, an upgrade, `service restart` and a crash: BYE, re-INVITE, UPDATE, INFO and hold from either side work, alone and on a pair.
- It is counted once, keeps its age, has its record, and stays on the list of the recording client. A call that has ended does not come back. A second INVITE with a Call-ID in use is refused.
- Damaged or old state never keeps the SBC from starting; it is set aside, with an alarm.
- A planned restart waits for calls that are being set up, longest for emergency calls, and never refuses a call to 911 for it.
- Before a commit or a rollback the API, the console and the web interface say what it does to the calls and how many there are.
- No commit or rollback cuts a ringing 911 call unless an administrator types `CUT THE RINGING 911 CALL` (API, `osbc-cli`, web interface, console of the SBC), and that is audited. An automatic revert waits instead and raises `config.revert.waits`.
- Calls that a restart does not bring back raise `signalling.calls.lost` on every path, also when the service keeps ending.
- On a pair the standby restarts only when the active node has its calls back. After a failover during a commit the configuration of the active node wins.

## Work Implemented

- `osbc-keepcalls` (`internal/keepcalls`): `drain`, `restore` and `confirm` in the unit of the signalling service, `watch` as a unit of its own. State only in `/run/osbc-calls` (memory, 0700).
- The script reads the kept calls (`dialog` `db_mode` 3 with `db_text`, tables of the slots, contacts, recordings and i3 identifiers), and refuses new calls that are not to 911 just before a restart.
- `cfgstore.ImpactOf` (which change ends calls), `GET /v1/config/impact`, `restart` and `calls_text` in the answers of commit and rollback, the same in the console and the web interface.
- Only as many calls are brought back as the shared memory has room for, emergency calls first, and `confirm` checks that each one is whole. After an unclean end the media relay is asked which sessions are over. Three ends by itself within 2 minutes: the next start is without the calls. The service starts with a full `/run`.
- A new configuration of the media relay restarts both services together (`osbc-relay-restart.service`), the signalling service waiting for its calls first. A relay that fails or hangs holds the signalling back for about 15 seconds at most, also at boot.
- The relay is asked only with `list` and `statistics`: its command `cli` makes RTPEngine abort from some 700 calls on. It is asked again when signalling is up, so that a relay that came late is not reported.
- Calls whose audio is gone, because the relay was started again or does not run, come back like the others. No BYE is sent: only a BYE or a person ends a call. They are counted (`silent`) and raise `signalling.calls.silent`.
- Warning `kept_calls_memory`: the license or the trunks allow more calls than the shared memory brings back. The overview says "emergency calls only" while the service waits before a restart.
- The support bundle has the numbers of the last restart (`status/kept-calls*.json`), never the saved calls.
- `Priority: psap-callback` from a trusted source is not refused before a restart. New counter `restart_refused`. The overview has the states `stopping` and `starting`.
- Alarms `signalling.calls.lost` (major) and `signalling.calls.uncopied` (minor).
- The replication holds the offer to the standby back while the active node misses calls (a quarter of an hour at most).
- The console of the SBC (`osbcadmin`): `config import` and `config rollback` say what they do to the calls and what came of them; `service restart signalling` waits and reports; `service restart media` restarts both services together. `keepcalls` and `media-restart` are in `show services` and `show logs`. Its limits are longer than those of a commit with a wait.
- A wait ends when the other node of the pair has the role, or when the host stops.
- Tests in containers: three kinds of end, with and without topology hiding, TCP and TLS, a TLS trunk, limits, damaged state, other configurations, a pair in six orders, and the units under systemd.

### For the release notes

- A commit no longer drops calls that are up. A commit can take up to 20 seconds longer, and with emergency calls two and a half minutes, because it waits for calls that are being set up.
- An SBC for 6,000 calls with SRTP, topology hiding, records and i3 logging needs `security.limits.shared_memory_mb` 640 to keep all of them through a restart; the default of 256 keeps about 2,800 of them.
- The first restart after the upgrade from an older release still loses the calls that are up: drain the node first.
- A commit still harms: calls that are being set up when the wait is over; the audio of all calls, when the media relay restarts (they stay up until a party hangs up); text and recordings, when their services restart; calls at a listening address or port that the commit closes; callers on TCP or TLS that do not listen at their Contact (they are not told when the other side hangs up).

### Brought up to main (branch `feat/keep-calls-main`)

- The branch of the pull request and its follow-on were merged with `main` (closed media, proxy sets, calls to proxy set elements, no automatic ending of calls, no preemption). The newest commit of the follow-on, `e9a8fdac` (a BYE after a crash of the relay), is not part of it.
- Nothing ends a restored call: no BYE for lost audio, and no deadline (the dialog gets the same ten years as a new one, within 32 bits).
- The tables `main` writes at the answer are made again: `up`, `live`, `src`, `age`/`longc`, `xdlg`, `recc`. The variables `lostc` and `progress` are kept, as the script reads them after the answer.
- A transfer call of a 911 center is never refused while a restart waits.
- A relay started since the save proves nothing about a call that may have ended: it is not ended.

Open:

- The peers' host names that the script resolved (`dnspeer`) are not made again on a node alone: a BYE to a peer whose Contact is such a name may not reach it until the name is resolved again.
- The review of `577921bb` of the follow-on branch was never done. An independent security review of this branch found seven problems, fixed in `900ef2d2`; the changes made after it (the refusal for a ringing 911 call, the alarm) have had no independent review.
- A 911 call that begins to ring between the last look and the stop is still cut by the drain after 60 seconds.
- The host-network revert timer does not look for ringing calls.
- Uncommitted work in the worktree of the follow-on branch (a local session database for a single node, so a restarted relay reloads its sessions) is not part of this.
- On a pair, the copy that the other node holds of a call that was cut while it rang stays counted until a person ends it (`early_timeout` is as long as any call, on `main` too).
- The first restart after the upgrade from a release without this still loses the calls. A call that is not answered is cut by a restart, also a 911 call that has rung longer than the wait.

### Security review fixes (`900ef2d2`)

- The buffer of `db_text` takes the longest field a call writes (a long SDP answer no longer keeps the service from starting).
- A call without audio, or whose audio the relay never had, is not dropped from the copy or ended.
- A restored call gives an address no trust it had not; the slot of a restored call cannot be taken for a `Via` branch.
- Expected transfers are kept through a restart. A stale copy is removed under the lock only.

### Owner's decisions after that

- A commit or rollback waits for a ringing 911 call and is then refused; new unit `osbc-restart-guard.service` (`osbc-keepcalls guard`), API field `confirm_ringing`, error `ringing_911`, console `anyway` with the phrase. A commit can now take up to 30 minutes in the worst case.
- Lost calls are remembered by the next start (`earlier` in the result) and published while the service is down, so `signalling.calls.lost` holds for an hour on every path.
- Unanswered calls that are not to 911 are cut after the wait, as before.

### Second security review (of `900ef2d2` and `b8460d9c`)

- A trunk that lists other addresses as its sources no longer has its own destination doubted after a restart (REFER and re-INVITE were refused); a destination taken out of a trunk still is (`kdest`).
- The look before a change says "none rings" only when the service answers or systemd says it has no process.
- `network revert anyway` in the console ends the wait of an interrupted change; `config confirm` works while a revert waits.
- With transfers on, the watch had the service write all its text tables (`db_text.dump`), which emptied the saved calls: a kill after that lost every call with no alarm. The watch now writes the transfer table itself. Test `TestAKillWithTransfersOnKeepsTheCalls`.
- A 911 call that still waits for the location server is seen by the look and by the drain.
- A refusal in the console no longer tells the three `network` commands to use `anyway`.

Full integration run on `f90f7268`: every package passed but two tests of `internal/render`, both of the tests and not of the product: one removed a table's copy to the other node with a pattern that no longer matched the table's line (a second test did the same and passed without testing anything), one expected a restart to lose the call. Both kinds are corrected and the three tests pass; the whole package was not run again after that.

### Third review

- The wait for the other ringing calls moved ahead of the restart (`osbc-restart-settle.service`), so that a 911 call that arrives in it still refuses the change; the stop that follows waits for no ordinary call. Open window: from the last look to the drain's first listing (not measured).
- A confirmation that finds a try of the waiting revert running waits 45 s at most, then answers busy, and the next try is held off for 3 minutes.
- Only Kamailio's "No such htable" means there is no location lookup; any other fault means not known.
- A trunk that the start before did not have no longer vouches for where a call was sent.

### Fourth review (of `179d3747`)

- After a last look with no 911 call ringing, new calls stay refused until the restart, and the stop refuses them before it lists.
- The last look refuses new calls only while it waits for ordinary ones; a ringing 911 call lets everyone in.
- A waiting revert that is refused only after things were changed backs off (up to 8 minutes).
- The restart on the previous files after a failed one looks for ringing 911 calls when the service runs.
- A confirmation has one time limit below the web server's (the lock wait and the helper's share).

### Fifth review (of `2ea27e8c`)

- Services that may not run the installed files (a failed restart that was not taken back) are noted, raise `config.services.stale`, and are restarted only by a person (commit, rollback, or a console restart), with the audio phrase where the media relay is restarted while calls are up.

## Testing Needed
- On the lab pair: a commit while a 911 call rings (refused; forced with the phrase), a commit-confirm that runs out while one rings (`config.revert.waits`, goes back after the answer).

- On the lab pair: a commit with calls up and one ringing, a rollback, a commit that is not confirmed, an upgrade, a `kill -9`, with a real trunk and phones.
- `ha switchover`, `ha leave` and `restart` in the console while a call rings and a commit waits for it: the role moves at once, the wait ends.
- `service restart signalling`, `service restart media` and `config rollback` in the console of the closed appliance.
- A failover while the active node restarts (the test has the two stores and the replication, not two whole hosts).
- SELinux enforcing on Rocky 9: the list in [KEEP-CALLS.md](../KEEP-CALLS.md#to-check-on-a-machine-with-selinux-enforcing).
- The times at several thousand calls on the real hardware (measured only on an emulated processor).
- TLS trunks and PBXs of customers: whether they listen at their Contact.

### Sixth review

The unattended retry of the fifth review restarted the media relay once no 911 call rang, which cuts the audio of answered calls. It is removed.

- No apply that the machine makes by itself restarts anything because of the note.
- A commit or a rollback by a person restarts what was left, and asks for the audio phrase first where the media relay is one of them.
- The note is under `/run`, so a start of the machine clears it; the restart of an upgrade and a console service restart clear it too.
- A sidecar that cannot be set up again no longer marks the services.
- A rollback to the running version from the console now restarts them; before, it answered that the configuration was in force already and did nothing.

### Seventh review

- The root helper's limit on how often did not pass on a person's request to restart what was left, so on an SBC it never happened. It does now, and a test goes through the helper.
- The alarm `config.services.stale` was raised during every restart. It is now raised for services that were left on other files, or for a restart that has not ended after 30 minutes.
