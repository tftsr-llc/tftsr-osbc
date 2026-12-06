# Ticket summary: smoke tests against the lab's callgens and SBC

## Description
The roadmap asked for a real end-to-end proof with callgen A -> SBC -> callgen B and two-way RTP. The lab has three callgens in k3s and two SBC VMs (sbc-1, sbc-2); the VMs were bare.

## Acceptance Criteria
- The SBC image runs on sbc-1 and a call from callgen A reaches callgen B with RTP both ways.
- The smoke suite passes against that lab: basic call, concurrent calls with real media, callee hang-up, unroutable number refused with the SBC's own 404.
- What the lab taught about the configuration is written down.

## Work Implemented
- x86_64 `osbc-sbc` image built on tftsr-build-01, loaded into podman on sbc-1 and sbc-2; the SBC on sbc-1 configured with trunks and routes to the three callgens.
- `internal/callgen`: `ListCalls`, `CallInfo.Direction` (tests first).
- `test/smoke`: `TestConcurrentCalls`, `TestCalleeHangupEndsTheCallersCall`, and a 404 check in `TestUnroutableCallFails`.
- `docs/TESTING.md` (lab run and lessons), `docs/ROADMAP.md`.

## Testing Needed
- `go test ./internal/callgen`; the smoke command in TESTING.md against the lab (4 of 4 pass).
- Open: the pair (HA) with and without failover (M4.7), TLS/SRTP, MSRP.

## Addendum: the pair (HA) in the lab
- The full image runs under systemd on sbc-1 and sbc-2 as a pair (virtual address 172.0.0.120): configuration through the REST API with commit confirmation, hand-over, split-brain resolution and return as standby all seen live.
- A call with media through the virtual address survives a killed active node (stall 3.4 s and 3.0 s) and a planned stop (0.5 s); the smoke suite passes against the pair.
- `test/lab` holds the scripts (bridge, links, restore, setup, failover run, configurations); `docs/TESTING.md` the results and the lessons.
- Open: fence, a lost HA link with both nodes alive, isolation, a lost gateway, TLS/SRTP.
