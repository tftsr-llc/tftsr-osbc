# CAC: a rate and burst limit per trunk

## Description
The first CAC slice capped the calls held to a trunk at once (`max_calls`). A trunk could still be hit by a surge of new calls (a misbehaving PBX or a dialler) that the cap on concurrent calls does not see. A trunk may now limit the rate of new calls.

## Acceptance Criteria
- `max_cps` (calls a second) and `cps_burst` (the size of the bucket; default the rate, never less than it, needs `max_cps`) are validated and read strictly from the configuration document.
- A burst larger than the bucket is cut: the calls over it are refused with `503` before anything is sent to the trunk, and counted as `cps_refused`.
- The bucket refills at the rate and holds at most the burst: after a quiet time a burst of the bucket's size gets through, no more.
- Emergency calls are never refused by the limit and spend no token. A call refused by `max_calls` spends no token. A retransmission is not judged again.
- Nothing of the limit is rendered for a configuration without one.
- A replayed INVITE (a retransmission as far as the call slot can tell) must not switch the call limits off: the mark of a retransmission is reset for every message (a script variable keeps its value from one message to the next in a worker; before, one replay switched `max_calls` and `max_cps` off in that worker, and about 60 replays in all 16). This fixes a bug of the first CAC slice too.
- Many rate-limited trunks cannot deadlock the workers: the bucket's tokens are locked and its time lives in a table the script never locks (one lock, no cycle).

## Work Implemented
The retransmission mark is reset at the start of `route[FLOOD]`. `internal/config` (`max_cps`, `cps_burst`, `Trunk.Burst`, bounds and validation), `internal/render/cac.go` (`cpsCheck`: the tokens under the entry's lock in the new `cps` table, the second they were counted in the never-locked `cpsts` table, the stats counter), `kamailio.go` (the `cps` table, the stats table and the retransmission mark also when only a rate limit is configured), `test/siprobe/cps.go` (the live scenario), docs (CONFIG.md, ROADMAP.md).

## Testing Needed
`make test lint`; the live scenarios (including a replay of an answered call's INVITE followed by a burst, which got 5 through before the fix) `go test -tags integration -run 'TestARateLimitedTrunk|TestTheRateProbe|TestAReplayedInvite' ./internal/render` (a real Kamailio: the burst, the refill capped at the burst, the emergency exemption, a replay of an answered call's INVITE followed by a burst, which got 5 through before the fix, and three mutations that must be seen); the full `make integration`. Not done: caps per source group or tenant, per-user caps, an exact cap under parallel INVITEs, a limit that is not judged in whole seconds.
