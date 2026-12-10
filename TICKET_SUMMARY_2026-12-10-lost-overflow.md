# LoST routing, slice 6: overflow, alarms, metrics

## Description
A call routed by location whose chosen trunk cannot take it now goes to `default_trunk` instead of failing. The sidecar's state reaches the alarm engine, which raises
`lost.unreachable`, `lost.default_routing` and `lost.unmapped_uri`, and outcome and latency counters are exposed in the existing Prometheus pipeline.

## Acceptance Criteria
- Chosen trunk full (call limit), over rate, TLS gate failing, or no address up: the call goes to the default trunk, with the caller's Request-URI, admission applied, no refusal counted.
- Chosen trunk answers 408/503 or nothing before ringing: the call moves to the default trunk keeping its slot and media; its call count moves with it.
- No loop (each trunk sees one INVITE), none when the chosen trunk is the default, none after ringing or for a cancelled call; retransmissions and CANCEL behave.
- Order with preemption: an emergency call preempts a regular call on the chosen trunk first; with none to end, it overflows.
- Alarms (closed catalogue, persistent, aggregated, hysteresis) fed by the existing status-file pattern (`osbc-sigstatus`, polled every 30 s); metrics carry no location or URI.
- Docs: LOST.md, ALARMS.md, MONITORING.md, ROADMAP.

## Work Implemented
- `internal/render`: overflow snippet in the refusals of non-default LoST trunks, `route[DISPATCH_OVF]`, overflow block in `failure_route[MEDIA_FAIL]`, read-only registry look for the preemption order, counters `lost_overflow_cac`, `lost_overflow_setup`, `lost_overflow_unavailable`, `lost_default_noanswer`, `lost_default_noworker`.
- `internal/sigstatus`, `cmd/osbc-lost`, `internal/api`, `internal/alarm`: sidecar scrape, alarms, metrics (float fields in the InfluxDB channel for the histogram sum).
- `test/siprobe/overflow.go`: probes for full, 503, 408, silent, ring, both, same, cancel, retransmissions, call count, preemption.

## Testing Needed
- Unit: `go test -race ./...`, `make lint`, `go vet -tags integration ./...`.
- Live (selected): `go test -tags integration ./internal/render/ -run 'TestLoSTOverflow|TestProbeDetects'`; mutation probes prove detection (no overflow, loop, call that rang, call count, preemption order).
- Still to do: a lab run with a real ECRF and trunks, and the full `make integration`.
- Known limits: a cancelled-call guard has no probe (the transaction layer already stops it); the caller sees 500 where the last trunk said 503.
