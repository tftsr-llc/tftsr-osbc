# SIPREC: marked calls are recorded after an HA takeover

## Description
After a switch of an HA pair the new active node did not know which calls were marked for recording (`record` on a trunk or rule), so calls already up, emergency calls included, lost their recording with no alarm.

## Acceptance Criteria
- On a pair the list of marked calls (`recq`) is copied to the peer with the dialogs; a single SBC copies nothing.
- The recording service of the standby starts nothing and ends what it holds; the active node records.
- On takeover the new active node records the marked calls that are up, emergency calls first.
- A role that is not known or not heard for 30 s counts as active: a lost word never costs a recording.
- Only the management service can set the role (the existing loopback guard); the body is strict.

## Work Implemented
- `internal/render/kamailio.go`: `recq` gets `dmqreplicate=1` on a pair.
- `internal/siprec/role.go`, `control.go` (`PUT /v1/role`), `client.go` (`SetRole`), `watcher.go` (`Standby`), `cmd/osbc-siprec/main.go`.
- `cmd/osbc-api/siprecrole.go`: tells the recording service the HA role every 5 s on a pair with a siprec section.
- `docs/SIPREC.md` updated.

## Testing Needed
- Unit tests added (render pin, role TTL, standby watcher, control, API pusher).
- Lab pair: place a call on a recording trunk, power off the active node, confirm the new active node opens a recording session within about 10 s.
