# Alarms for the signalling service and the media relay

## Description
The alarm engine could only alarm on what the management service itself knows. The management service runs without privilege and cannot ask systemd or the signalling service's control socket. A small helper (a user of its own in the signalling service's group, not root) now publishes the state of the signalling service and the media relay, and the management service raises alarms from it.

## Acceptance Criteria
- `osbc-sigstatus publish` (every 30 s from a timer) writes `/run/osbc-sigstatus/status.json`: the state of `kamailio` and `rtpengine` (as systemd says it), the counters table and the TLS table of the signalling service; what cannot be read is recorded as unknown, not as empty. It only reads, and its unit gives it no capability, no network and no writable path but its own directory.
- The management service reads the file only when it is a plain file nobody else can write, of the right version, not older than two minutes and not from the future.
- Alarms: `signalling.down`, `signalling.restarting` (three restarts in ten minutes), `media.relay.down` (only when the unit exists on this host), `trunk.tls` (a TLS trunk with no verified address for a minute), `emergency.refused` (an emergency refusal counter rose in the last ten minutes), `signalling.status.unknown` (no current status). While the status is not current the signalling alarms are neither raised nor cleared.

## Work Implemented
- `internal/sigstatus` (collect, parse the kamcmd table dump, publish, read), `cmd/osbc-sigstatus`, units `osbc-sigstatus.service` and `.timer`, the image builds, ships and enables them.
- `internal/api/alarmsig.go`: the tracker (restarts over time, emergency counters, how long a TLS trunk has had no verified address) and the wiring in `SyncAlarms`; `cmd/osbc-api`: `-sigstatus-file`, the running configuration's TLS trunks.
- Six alarms added to the catalogue and `docs/ALARMS.md`; ROADMAP.
- Tests, including a live check that the parser reads the signalling service's own output.

## Testing Needed
- `go test ./...`, `make lint`, `make integration`.
- On a test SBC: `systemctl stop kamailio`; within a minute `show alarms` shows `signalling.down`; start it again and the alarm clears; `systemctl stop osbc-sigstatus.timer` and after two minutes `signalling.status.unknown` appears.
