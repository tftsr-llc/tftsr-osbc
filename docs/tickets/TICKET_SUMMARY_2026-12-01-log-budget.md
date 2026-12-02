# Every log line a peer can cause goes through a log budget

## Description
Warnings about replies from a trunk (unparseable reply, two Content-Length headers, To-tag equal to From-tag, several SDP parts, relay failure, media address in a body), a refused answer ending a call, a required-SRTP refusal, a refused body and a trunk failing over were written without the rate limit that request warnings already had. A misbehaving or hostile peer could fill the log.

## Acceptance Criteria
- Every `xlog` the generated scripts (`kamailio.cfg` and `routes.cfg`) can write on a peer's account sits directly under a log budget guard: `LOG_OK` for outsiders (and for replies before they are matched to a transaction), `LOG_OK_T` for the refusals of trusted sources and calls, and a new `LOG_OK_R` for what a trunk's replies cause, so a misbehaving trunk cannot hide the trusted refusals. The exceptions (the budget's summary, timer and probe-state lines, one line that needs a failed `t_reply`) are named in the test with their reason.
- A render test fails when a new log line is added without a budget, for the plain, failover and emergency configurations.
- The generated script still passes `kamailio -c` and the live integration suite.

## Work Implemented
- `internal/render/kamailio.go`: the reply and call-path log lines wrapped in a budget; new `route[LOG_OK_R]`.
- `internal/render/egress_script.go`: the JavaScript egress checker logs only through `warn()`, at most 5 lines a second per worker.
- `internal/render/cac.go`: cap and rate refusals use the trusted budget; the redirect refusal uses the reply budget.
- `internal/render/tls_probe.go`, `internal/render/failover.go`: the TLS gate, TLS reply name check and "no address is up" lines budgeted.
- `internal/render/kamailio_test.go`: `TestEveryLogLineIsBudgetedOrBoundedAnotherWay` (both files; plain, failover, emergency and TLS configurations; the guard must be the line directly before).
- `docs/ROADMAP.md`: the noisy-log item closed; the stale part of the media-release item corrected (dialog timeouts are handled by `dialog:end`).

## Testing Needed
- `go test ./...`, `make lint`, `make integration` (full real-stack run).
- Send a burst of malformed replies from a stub trunk and check the log shows at most 20 lines a second plus the "suppressed" summary.
