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
- Alarms `signalling.calls.lost` (major) and `signalling.calls.uncopied` (minor).
- The replication holds the offer to the standby back while the active node misses calls (a quarter of an hour at most).
- Tests in containers: three kinds of end, with and without topology hiding, TCP and TLS, a TLS trunk, limits and preemption, damaged state, other configurations, a pair in six orders, and the units under systemd.

### For the release notes

- A commit no longer drops calls that are up. A commit can take up to a minute longer, because it waits for calls that are being set up.
- The first restart after the upgrade from an older release still loses the calls that are up: drain the node first.
- A commit still harms: calls that are being set up when the wait is over; the audio, when the media relay restarts; text and recordings, when their services restart; calls at a listening address or port that the commit closes; callers on TCP or TLS that do not listen at their Contact (they are not told when the other side hangs up).

## Testing Needed

- On the lab pair: a commit with calls up and one ringing, a rollback, a commit that is not confirmed, an upgrade, a `kill -9`, with a real trunk and phones.
- A failover while the active node restarts (the test has the two stores and the replication, not two whole hosts).
- SELinux enforcing on Rocky 9: the service writes and reads `/run/osbc-calls`.
- The times at several thousand calls on the real hardware (measured only on an emulated processor).
- TLS trunks and PBXs of customers: whether they listen at their Contact.
