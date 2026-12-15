# MSRP relay: the call interface and the signalling script

## Description

The MSRP relay (`osbc-msrp`) was installed and run by the apply but nothing sent it a call: MSRP in an SDP was still refused. This slice reads, checks and rewrites the
descriptions in the relay (Go, tested and fuzzed) and makes the signalling script hand an MSRP offer to it, hand the trunk's answer to it, and end the session with the call.
Scope: one plain MSRP stream per call, from a caller to a trunk marked `msrp`.

## Acceptance Criteria

- A call with one `m=message ... TCP/MSRP` stream to a trunk with `msrp: true` is set up: each side is given the relay's address, port, path and role and nothing of the other's.
- A text crosses each way; the paths in the messages are rewritten to the relay's.
- The caller's address given to the relay is the packet source, never a value from a SIP header; the trunk's addresses are the ones in the configuration.
- Any other MSRP (a trunk without the flag, audio beside MSRP, a late offer, a later description in the call, MSRPS, more than one stream) is refused (488); a relay that is down gives 503.
- The relay's session ends with the call on every path (BYE, CANCEL, a refused answer, a failed call, the dialog's end); waiting offers are limited per source and time out.
- An MSRP call is never moved to another trunk.

## Work Implemented

- `internal/msrp/sdp.go`: strict SDP parser (`ParseSDP`, fuzzed) and writer (`SDP.Render`).
- `internal/msrp/calls.go`: `POST /v1/calls`, `/v1/calls/{id}/answer`, `/v1/calls/{id}/end`; roles, per-source pending cap, answer timeout, advertised-address check, one-line (`hex`) replies; refused answers end the session.
- `cmd/osbc-msrp`: one relay port for all listen addresses; the call interface is on when the port is known.
- `internal/config`: a trunk with `msrp` needs 1 to 16 addresses.
- `internal/render/kamailio.go`: `route[MSRP_OFFER]`, `route[MSRP_ANSWER]`, `route[MSRP_END]`, the trunk's flag and addresses, http_client shared with LoST, the refusal of any other description in an MSRP dialog, no move to another trunk.
- `test/siprobe/msrp.go`, `internal/render/msrp_integration_test.go`: live scenarios and mutation tests.
- Docs: `docs/MSRP.md`, `docs/CONFIG.md`.

## Testing Needed

- `make lint`, `go test ./...`, and `go test -tags integration ./internal/render -run MSRP` (needs the `osbc-sbc:dev` image).
- On the lab pair: a real call with the MSRP units (socket, guard, firewall port) once the section is on.
