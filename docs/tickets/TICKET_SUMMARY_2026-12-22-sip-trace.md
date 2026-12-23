# SIP trace on demand

## Description

An operator who looks into a call that fails had to have a capture feed and a collector outside the SBC. The owner decided on 2026-12-22 on a trace that a person starts with a filter and a time limit, held in memory only, that shows the headers and the SDP without the encryption keys and leaves out the caller's location and every other body, for the operator and admin roles, each trace audited. Design and limits: [TRACE.md](../TRACE.md).

## Acceptance Criteria

- A trace is started for a number, a trunk or a Call-ID, for 1 to 60 minutes; one at a time on a node. It ends by itself, also when the service that started it is gone.
- The page shows the calls that were caught and, for each, a ladder of its messages with their text.
- No key, location or body other than SDP is kept or shown, and nothing is written to disk.
- A call never waits for a trace: the queue is bounded, and what does not fit is counted and shown. With no trace a message costs one look at a table.
- Only `operator` and `admin` can trace; the start, the end and each call that is opened are in the audit log, with no more than the last four digits of a number.
- Capture feeds, i3 logging, LoST routing and a pair work as before.

## Work Implemented

- `internal/trace`: what may be shown of a message (`redact.go`), the calls in memory with their limits (`store.go`), the trace in the signalling service (`service.go`), and the socket between the two services (`socket.go`).
- `internal/render/trace.go`: the filter and the queue in the script. The two hooks every message passes are now written in one place for the trace, the capture feeds and the i3 logging, and the replies the SBC sends pass them always (`onsend_route_reply`).
- `cmd/osbc-trace` and `packaging/sbc/osbc-trace.service`: its own user, no network, no file, no swap; image, appliance check.
- `internal/api/trace.go`, the permission `trace.manage`, the page `internal/gui/assets/ui/trace.js`.
- Docs: `TRACE.md`, `API.md`, `GUI.md`; the roadmap line that said i3 logging sends nothing.

## Testing Needed

- Unit tests with a fuzz test of the part that cuts; the script's hooks in each combination of features.
- Against the real signalling service (`-tags integration`): a whole call by number, by trunk, by Call-ID, none of another number, nothing copied once ended; an emergency call with a location beside i3 logging.
- The capture, i3, LoST and pair integration tests again, because their hooks moved.
- Live on the lab pair: a trace during the 911 scenarios; the page by eye in light and dark.

## Results, 2026-12-22

- Live on the pair, through the API: the 11 emergency scenarios of set 1 pass with a trace running; it caught all 10 calls to 911 with their ladders, among them one with a location, a location reference, an SRTP key and a password in it, of which nothing was shown. The first run showed that the answers the SBC gives by itself (403, 488) were missing: they are in the trace now (`event_route[sl:local-response]`), checked in a second run.
- The page was looked at in a browser with made-up data in light and dark, not yet against the lab.
- Two LoST integration tests fail on the machine they were run on, on `main` too: one because the emulator of that machine stops in the sandbox of the unit, one because its local image has an older `osbc-lost`. The other capture, i3, LoST and pair tests pass.

## Security review

Three rounds. Fixed after the first: parameters of the authentication headers, addresses in `Geolocation` with broken brackets, encoded and folded places, keys in unusual SDP attributes (what is shown is now a list of what is known to be safe), and a pace for opening calls. Fixed after the second: a password inside a SIP address, the cell of a mobile caller in any header, and useful text that was cut without need. The third found no more than malformed addresses and unusual header names, closed too. To measure once under load: an answer the SBC gives by itself is parsed once more, also with no trace.
