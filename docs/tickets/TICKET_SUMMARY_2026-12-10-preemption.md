# OSBC: emergency call preemption of regular calls at a trunk's call cap

## Description

A trunk capped by `max_calls` refused an emergency call at the cap like any other. Now a trunk may set `preemption`: an emergency call that finds the trunk full ends one regular call to make room, and goes on at once. If no regular call can be ended it is refused with `503 Emergency Call Failed`.

## Acceptance Criteria

- `trunks[].preemption` (bool, default off) needs `max_calls` and the emergency class; validation refuses it otherwise. Off, behaviour is exactly as before (plain 503 at the cap).
- Only regular calls to that trunk are ended, never an emergency call (ringing or answered). Newest first; a call that rings (CANCEL, caller gets 487) before an answered one (BYE to both legs with `Reason: preemption ;cause=3 ;text="Generic Preemption"`, RFC 4411 section 5).
- Only a strong marker preempts (service URN, `Resource-Priority` esnet.*, a dialled number); `Priority: emergency` and the `emergency` namespace keep emergency routing and reserve but at the cap get the plain refusal.
- A call is ended only after the emergency call is accepted (slot taken, dialog made): a quiesce, license, 482 or TLS-gate refusal ends nothing; a retransmission ends nothing more.
- The gate runs just before the relay: media and body refusals (488, 503 Media Unavailable) end no call; the slot and the media session are freed if nothing can be ended.
- The gate is not run when the realm or send socket is unusable (the relay refuses the call anyway); a refused emergency call frees its media, answers, then frees the slot; the registry number and details are written under the counter's lock; `preempt_unregistered` counts calls left out of the registry.
- The timer runs every 100 ms; `max_calls` must be below the carrier's channel limit (documented).
- A call with a strong marker from a source that may not mark is a last-resort victim: ended only when no ordinary regular call is left (`preempt_lastresort`, a log line at most once a minute per trunk). An eligible-source emergency call is never registered.
- After a failover or a failback the call counter restarts from the highest number of the copied list.
- The emergency call is not delayed; the count may exceed `max_calls` until the victim ends.
- Nothing to end: `503 Emergency Call Failed`, `Retry-After: 1`.
- Counters `preempt_early`, `preempt_established`, `preempt_failed`. The Reason names no internal address.

## Work Implemented

- `internal/config` (`Trunk.Preemption`, validation); `internal/render/preempt.go` and `cac.go`, `kamailio.go`: a per-trunk registry of regular calls in shared memory (htable `pv_N`, details `pvd`, queue `pvq`, marks `pvm`), registered when the call is admitted, moved to answered at `dialog:start`, removed at `dialog:end` and `dialog:failed`; `route[PREEMPT_N]` chooses and takes the victim under a lock; a ringing victim gets `t_cancel_callid`; an answered one is queued and `route[PREEMPT_TIMER]` (every second) loads its dialog (`dlg_get`, with a second check of the emergency flag) and sends `dlg_bye("all")`; `event_route[tm:local-request]` adds the Reason to the BYE.
- Tests: config, render (unit), live scenario `preempt` in `test/siprobe/preempt.go` with `internal/render/preempt_integration_test.go` (CANCEL and 487, BYEs with Reason on both legs, newest first, emergency calls never ended, the 503 with Retry-After, counters, preemption off) and mutations (emergency calls registered, oldest first, no Reason, the old order of the gate, a weak marker preempting); live tests for quiesce, license limit, 482, a retransmission, every marker, the counter restart.
- Fixes after the security review: the preemption moved to `route[PREEMPT_GATE]` after the slot and `dlg_manage`; counter restart from the registry; `preempt_established` counted after the BYE; strong/weak markers (flag 3).
- Docs: `docs/EMERGENCY.md`, `docs/CONFIG.md`, `docs/ROADMAP.md`, `docs/MONITORING.md`. Alarms and CDR fields are separate items.

## Testing Needed

- `make lint`, `go test ./...`, `go vet -tags integration ./internal/render/`, then `make integration` (the new live tests ran alone against `osbc-sbc:dev`).
- On a real carrier or lab: fill a capped trunk, place a 911 call, watch a regular call end (CANCEL/487 or BYE with Reason) and the 911 INVITE reach the trunk; fill it with 911 calls only and check `503 Emergency Call Failed`.
- Not tested: TCP and TLS, an HA pair (registry copied by DMQ), a trunk that does not answer CANCEL, 100000 calls (the victim list is scanned whole), a burst of emergency calls (may end more calls than needed).
