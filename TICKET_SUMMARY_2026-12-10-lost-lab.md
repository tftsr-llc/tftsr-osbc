# LoST routing, slice 7: lab run, load check and a counter fix

## Description
LoST routing is proved against the lab's real LoST simulator (the call generator's, plain HTTP at `http://172.0.0.92:3100/lost`) with the real SBC image and the real `osbc-lost` sidecar, and a short load check models the 6000-concurrent-call target with a 1.5 s ECRF latency. A known counter bug of the overflow gate is fixed.

## Acceptance Criteria
- A call moved by the preemption gate to a default trunk that needs no call ended is counted `lost_overflow_setup` only when it can be sent; where the send socket cannot be set (several listen addresses) it is refused and counted `lost_overflow_unavailable`.
- The integration test (opt-in with `OSBC_LOST_LAB=on`; skipped with a reason when the simulator does not answer or does not identify itself) shows: urn:service:sos INVITEs with civic and geodetic PIDF-LO bodies from the call generator's data reach the trunk whose `lost_uris` match the simulator's answer; another jurisdiction reaches another trunk; the simulator logs exactly one query per call carrying `emergencyCallIncidentId`; an unmapped URI goes to the default trunk and raises the `unmapped-uri` outcome that raises `lost.unmapped_uri`; a blackholed simulator goes to the default trunk at once.
- The load check reports the numbers and what saturates.
- Docs: LOST.md, ROADMAP (LoST status; dereference and i3 logging stay planned).

## Work Implemented
- `internal/render/preempt.go`, `kamailio.go`: the return at no need to end a call is inside the `sockok == 1` branch of the gate, which counts the setup there (and `lost_overflow_unavailable` otherwise); `route[LOST_MOVE]` counts a move only outside the gate (the `ovpv == 0` exception is gone). Unit test `TestTheGateCountsAMoveWithNoPreemptionOnlyWhenTheSocketIsSet` failed first.
- `internal/render/lost_lab_integration_test.go`: lab tests (routing by the simulator's answer, cache, one query per call with the IDs, unmapped and notFound, blackhole with `--cap-add NET_ADMIN` on the throwaway container only). The shared simulator's log is read by Call ID, never cleared.
- `internal/render/lost_load_integration_test.go` (runs only with `OSBC_LOST_LOAD=1`), `test/siprobe/lostload.go`, `lostServer` latency from `LOST_LATENCY_MS`, `test/siprobe/labpidf.go` (PIDF-LO bodies of the call generator's built-in HELD data), a fourth trunk port in the probe, `newSBCWith` for extra `docker run` arguments.
- `docs/LOST.md` (lab table, load table), `docs/ROADMAP.md`.

## Testing Needed
- `go test -race ./...`, `go vet -tags integration ./...`, `golangci-lint run` (with and without `--build-tags integration`): green.
- `OSBC_LOST_LAB=on go test -tags integration -run TestLoSTLab ./internal/render` against the lab: 3 tests pass; skipped with a message when the simulator is unreachable.
- `OSBC_LOST_LOAD=1 go test -tags integration -run TestLoSTLoad -v ./internal/render`: see LOST.md for the numbers.
- `go test -tags integration -run 'TestLoSTOverflow|TestLoSTRoutes|TestLoSTFailures'` passed on the image. The full `make integration` was not run.
- Not verified: HTTPS or mutual TLS and LoST redirects against the simulator (it has neither); the `lost.*` alarms themselves (only the sidecar counter they are decided from); the load figures on the VRTX or any real hardware.
