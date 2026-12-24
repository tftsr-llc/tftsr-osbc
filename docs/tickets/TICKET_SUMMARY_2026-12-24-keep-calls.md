# Calls survive a restart of the signalling service

## Description

Nearly every commit restarts Kamailio. Until now the calls that were up lost their signalling: the BYE got 404, the other side was never told, the call detail record and the recording were not closed, limits counted wrong, and a new INVITE with the same Call-ID could take over the media. On a pair the same happened when both nodes restarted close together. [KEEP-CALLS.md](../KEEP-CALLS.md) has the measurements before the change, the ways that were compared and the design.

## Acceptance Criteria

- A call that is up goes on after a commit, a rollback, a commit that goes back by itself, an upgrade, `service restart` and a crash: BYE, re-INVITE, UPDATE, INFO and hold from either side work, alone and on a pair.
- It is counted once, keeps its age, has its record, and stays on the list of the recording client. A call that has ended does not come back. A second INVITE with a Call-ID in use is refused.
- Damaged or old state never keeps the SBC from starting; it is set aside, with an alarm.
- A planned restart waits for calls that are being set up, longest for emergency calls, and never refuses a call to 911 for it.
- Before a commit or a rollback the API, the console and the web interface say what it does to the calls and how many there are. Nothing is refused because of it.
- On a pair the standby restarts only when the active node has its calls back. After a failover during a commit the configuration of the active node wins.

## Work Implemented

- `osbc-keepcalls` (`internal/keepcalls`): `drain`, `restore` and `confirm` in the unit of the signalling service, `watch` as a unit of its own. State only in `/run/osbc-calls` (memory, 0700).
- The script reads the kept calls (`dialog` `db_mode` 3 with `db_text`, tables of the slots, contacts, recordings and i3 identifiers), and refuses new calls that are not to 911 just before a restart.
- `cfgstore.ImpactOf` (which change ends calls), `GET /v1/config/impact`, `restart` and `calls_text` in the answers of commit and rollback, the same in the console and the web interface.
- Only as many calls are brought back as the shared memory has room for, emergency calls first, and `confirm` checks that each one is whole. After an unclean end the media relay is asked which sessions are over. Three ends by itself within 2 minutes: the next start is without the calls. The service starts with a full `/run`.
- A new configuration of the media relay restarts both services together (`osbc-relay-restart.service`), the signalling service waiting for its calls first. A relay that fails or hangs holds the signalling back for about 15 seconds at most, also at boot.
- The relay is asked only with `list` and `statistics`: its command `cli` makes RTPEngine abort from some 700 calls on. It is asked again just before calls are ended, so that a relay that came late costs nobody a call.
- Calls whose audio is gone, because the relay was started again or does not run, are ended with a BYE to both sides, counted as lost with the alarm. They do not hold back the standby, because they never come back; calls lost without a BYE, or an unknown number, do.
- Warning `kept_calls_memory`: the license or the trunks allow more calls than the shared memory brings back. The overview says "emergency calls only" while the service waits before a restart.
- The support bundle has the numbers of the last restart (`status/kept-calls*.json`), never the saved calls.
- `Priority: psap-callback` from a trusted source is not refused before a restart. New counter `restart_refused`. The overview has the states `stopping` and `starting`.
- Alarms `signalling.calls.lost` (major) and `signalling.calls.uncopied` (minor).
- The replication holds the offer to the standby back while the active node misses calls (a quarter of an hour at most).
- The console of the SBC (`osbcadmin`): `config import` and `config rollback` say what they do to the calls and what came of them; `service restart signalling` waits and reports; `service restart media` restarts both services together. `keepcalls` and `media-restart` are in `show services` and `show logs`. Its limits are longer than those of a commit with a wait.
- A wait ends when the other node of the pair has the role, or when the host stops.
- Tests in containers: three kinds of end, with and without topology hiding, TCP and TLS, a TLS trunk, limits and preemption, damaged state, other configurations, a pair in six orders, and the units under systemd.

### For the release notes

- A commit no longer drops calls that are up. A commit can take up to 20 seconds longer, and with emergency calls two and a half minutes, because it waits for calls that are being set up.
- An SBC for 6,000 calls with SRTP, topology hiding, records and i3 logging needs `security.limits.shared_memory_mb` 640 to keep all of them through a restart; the default of 256 keeps about 3,000 of them.
- The first restart after the upgrade from an older release still loses the calls that are up: drain the node first.
- A commit still harms: calls that are being set up when the wait is over; all calls that are up, when the media relay restarts (they get a BYE); text and recordings, when their services restart; calls at a listening address or port that the commit closes; callers on TCP or TLS that do not listen at their Contact (they are not told when the other side hangs up).

## Testing Needed

- On the lab pair: a commit with calls up and one ringing, a rollback, a commit that is not confirmed, an upgrade, a `kill -9`, with a real trunk and phones.
- `ha switchover`, `ha leave` and `restart` in the console while a call rings and a commit waits for it: the role moves at once, the wait ends.
- `service restart signalling`, `service restart media` and `config rollback` in the console of the closed appliance.
- A failover while the active node restarts (the test has the two stores and the replication, not two whole hosts).
- SELinux enforcing on Rocky 9: the list in [KEEP-CALLS.md](../KEEP-CALLS.md#to-check-on-a-machine-with-selinux-enforcing).
- The times at several thousand calls on the real hardware (measured only on an emulated processor).
- TLS trunks and PBXs of customers: whether they listen at their Contact.
