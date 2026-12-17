# SIPREC recording client (first slice)

## Description

The SBC records calls at a recording server (SIPREC, RFC 7866 and RFC 7865), started only by an administrator through the management API, with fail-open behaviour for emergency calls. Kamailio has no SIPREC module, so the client is ours: it copies a call's media through the relay's subscribe commands and opens the recording session itself.

## Acceptance Criteria

- A `siprec` section (ordered servers, `active-standby` or `parallel`, UDP, wait) is validated, licensed (`siprec`), exported and imported, and applied without dropping calls.
- `POST /v1/recordings` (admin) records an answered call by its Call-ID; `DELETE` ends it; `GET` lists them (operator, admin). Each is audited. No SIP message can start a recording.
- The recording INVITE carries SDP with labelled streams and RFC 7865 metadata with UTC times, both participants and the NENA identifiers when the dialog has them.
- The recording client never holds the signalling service's control socket: a read-only helper answers one question about one call.
- A recording failure never affects the call; an emergency call that could not be recorded raises a critical alarm.
- Ordered servers: the next is tried when one does not answer; `parallel` records at N servers.
- Both directions of the media reach the recording server, the call's own media is undisturbed, and the copy stops when the recording ends (tested against the real relay).

## Work Implemented

- `internal/siprec`: metadata, INVITE/ACK/BYE builders, UDP dialer with RFC 3261 retransmission, RTPEngine subscribe client, ordered server group with fail-open, service table with counters, loopback control and client, the lookup helper protocol, service configuration and status files.
- `cmd/osbc-siprec`, `cmd/osbc-dialog`, their units, the firewall guard for the control port, the setup script and unit, image entries, tmpfiles, apply helper groups.
- `internal/config` (section and validation), `internal/render` (license gate, service file), `internal/deploy`, `internal/cfgstore` (the fourth sidecar, set up alone), `internal/configdoc` (the section travels in an export; the older golden is kept).
- `internal/api`: three routes, permissions `recordings.read` and `recordings.manage`, alarms `siprec.status.unknown`, `siprec.unrecorded`, `siprec.no_server`.
- Docs: SIPREC.md, CONFIG.md, API.md, ALARMS.md, ROADMAP.md.

## Testing Needed

- Unit: `go test ./...` (new packages `internal/siprec`, `cmd/osbc-siprec`, `cmd/osbc-dialog`, packaging tests).
- Live: `OSBC_SBC_IMAGE=osbc-sbc:it go test -tags integration -run TestACopyOfEach ./internal/siprec` (real RTPEngine), then the full suite.
- On the lab pair: record a real call to a recording server of your own (a SIPREC-capable one) and check the metadata it stores; try a server that does not answer (alarm for an emergency call, `502` otherwise); stop the client mid-recording and check the server ends the session.
