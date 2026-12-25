# No call is ended but by a BYE or a person

## Description

Owner's rule (2026-12-24): "No call drops (911 or otherwise) unless someone manually terminates it, or we recive a BYE from any end of the call". The SBC ended answered calls by itself: at `max_call_seconds` (an emergency call was cut without telling either end), on a missing ACK, to make room for an emergency call (preemption), by the media relay's timeouts and by the text relay's idle time.

Confirmed follow-ups: (a) preemption goes: an emergency call at a full trunk is let in above the limit, with an alarm and a counter; (b) the dead-call check (branch `feat/dead-calls`, not part of this work) may end calls on a clear "no such call".

## Acceptance Criteria

- No timer of the signalling service, the media relay or the text relay ends an answered call or releases its media.
- `max_call_seconds` still loads; it is the age at which the alarm `calls.long` names the call.
- No call is ended for another. An emergency call with a strong marker, or to 911 from a trusted source, goes over a full trunk's limit: counter `cac_exceeded_emergency`, alarm `calls.emergency.overlimit`.
- An administrator can end any call, on the active node of a pair too.
- An unanswered 911 call (dialled or strongly marked) has no ring limit; other calls keep it (docs/EMERGENCY.md, "An unanswered 911 call"). Lab check: a 911 call left ringing past `ring_seconds` toward a real queue.
- A cancelled call is released also when the far end answers nothing: the caller gets the 487 10 to 30 s later (CANCEL and `calls end`). Lab check: ring a 911 call, take the far end off the network, hang up; repeat with `calls end`.
- A list of the calls that are up (`calls list`, `GET /v1/calls`), the alarm `license.calls.full`, and a hard small number that a burst cannot pass. A weak marker does not pass a paid license's number.
- Known gap: a call whose end the standby never heard of stays there until a person ends it (needs a design).
- Under a paid license (Business, PSAP, `enterprise`, grace included) a 911 call is never refused for the licensed number of calls, on one node and on a pair: counter `license_exceeded_emergency`, alarm `calls.emergency.overlimit` (owner decisions 2026-12-24, replacing 2026-12-08). The free tier and a trial stay at a hard 5, 911 included; a trial is held to 5 whatever its file says. Lab is unchanged (2, hard).

## Work Implemented

| Path | Before | Now |
|---|---|---|
| Call cap (`CAP_TIMER`, `CAP_CALL`) | BYE to both ends; emergency call cut silently | removed; age alarm `calls.long` |
| Dialog `default_timeout` | cap + 240 s | ten years |
| Dialog `noack_timeout` (missing ACK) | BYE after 70 to 160 s | ten years; the answering side sends the BYE itself (RFC 3261 13.3.1.4) |
| Tables `calls`, `topo`, `recq`, `cdrl`, `up` | expired after the cap + 1 h | stay as long as the call |
| Preemption | ended a regular call | removed; over the limit |
| RTPEngine `timeout`, `silent-timeout`, `final-timeout` | cap + 5 min, hard limit | ten years, no hard limit |
| RTPEngine `redis-expires` (pair) | 1 day (default) | ten years |
| MSRP relay idle time | 6 h | ten years |
| Call detail record durations | unknown above 49 h | up to ten years |
| License call limit, paid license | refused a 911 call over it | let in over it and counted |
| Trial license | the number in its file | 5 |
| End one call | only all calls of a quiesced node | `POST /v1/calls/end`, `api calls end` |

Left as they are (no answered call with audio is ended):

- A call that is not answered ends at `ring_seconds` (408), a queued 911 call included.
- An answer whose media the SBC refuses ends the call at once (it never had audio).
- TCP and TLS idle connection lifetime (cap + 1 h) and a lost connection end no call. No session timers and no dialog keepalive are configured.
- MSRP text (not audio) still ends when its connection to a dialled peer drops, a frame is malformed, or a transaction gets no answer.
- A person's actions (quiesce and force, `dlg.end_dlg`, a commit that restarts a service, upgrade, restart) may end calls.
- A restart or crash of the signalling service on a single node loses its dialogs.

Later changes (security review, owner decisions of 2026-12-25):

- Unanswered dialogs with no transaction (copies of the other node's ringing calls) are removed: by `osbc-sigstatus` on the active node only, and by `calls end`.
- `calls list` shows the source address and ringing age; alarm `calls.ringing.long` (over 10 minutes); `calls end` takes a source address and ends its ringing calls.
- The 911 ring time is 268,000,000 ms (about 74 hours); the former value wrapped to about 33 hours.
- Going over a license or trunk limit needs both a strong emergency marker and an emergency destination.
- A cancel to a silent destination releases the call entry and the media session.
- Topology entries of further early To-tags keep the ring-time lifetime.

## Dependencies

`osbc-reaper` is not changed here. Without the change on branch `fix/relay-foreign-delete` it still releases a session without a dialog that is idle for 1 h (5 min when ports are critical), which after a restart can be a call that is up. Both must ship together. With no relay timeout, a session that the reaper keeps stays until the relay restarts; `calls end` reaches only calls with a dialog.

## Testing Needed

- Full `make integration` on the merged branch.
- Lab: a call held longer than a shortened `max_call_seconds` (alarm, audio both ways), then `api calls end`; a silent or held call for more than 12 h; a 911 call at a full trunk toward the real carrier; a 911 call over a paid license's number on one node and on a pair; the sixth call refused, 911 included, under a trial and in the free tier; `calls end` on the active node of a pair, and refused on the standby; a failover with a call older than a day (media still there); a call without ACK.
