# The "Lows": connection limit, numbers of calls, calls per second, first user sync

## Description

Four small items left over from earlier reviews. They were only named, so the code decided what each means:

- **Second listener caps.** The management address of a pair is served by a second listener. It had its own limit, so a pair held 512 connections and 32 from one address; the manual says 256 and 16.
- **Numbers of calls.** A call that was sent to a trunk and has no answer yet is in no count of the signalling service. The upgrade waited only for that count, and the web interface said "Drained" at a count of 0. In Grafana the sums counted the calls of a pair twice, because the standby holds copies of them.
- **Calls per second.** There was no counter of call attempts.
- **First user sync.** A standby takes the users of the active node in place of its own. Only the audit log said so.

## Acceptance Criteria

- Both listeners together hold at most 256 connections, 16 from one address.
- The upgrade does not restart the signalling service under a call that is being set up. "Drained" is said only when the service has decided it.
- Each new INVITE of a trusted source counts once, also when it is refused. Retransmissions, re-INVITEs and strangers do not count. The metric has no label, and the count never refuses a call.
- The operator is told before the commit, before the sync, and after it. No name is shown to someone who may only read the status.

## Work Implemented

- `api.ConnLimit`, shared by both listeners.
- `sigstatus.CallsLeft`; the wait of the upgrade wants no call twice in a row, 5 seconds apart. `drained` in `GET /v1/overview`. `GET /v1/maintenance` has a new field `calls_up`, the number the dashboard shows; `calls` still counts the calls being set up. The Grafana sums leave out the standby, unless only the standby is chosen. The web interface says that the calls of a standby are copies.
- Counter `call_attempts` in `route[FLOOD]`, exported as `osbc_call_attempts_total`; panel "Call attempts (per second)" in the built-in charts and in Grafana. The history uses the time a counter was read, so that one published every 30 seconds and sampled every 15 is an even rate.
- `auth.json.joined` beside the user store, `ha.accounts` in `GET /v1/overview`, notices on Overview, Users and tokens, and Review and commit.
- Manuals: API, GUI, HA-REPLICATION, MAINTENANCE, MONITORING, UPGRADE, ROADMAP.
- After the security review: `calls` keeps its meaning (a script that waits for 0 must not cut a call being set up); `auth.json.dropped` is named only when this sync wrote it; no notice on a pair that is in step, on a node that was only ever active, or after a password change; the limits of the Grafana sums are in the manual.

## Testing Needed

- Done: unit tests, each seen to fail first; `kamailio -c` on one rendered configuration.
- Open, with containers: `TestCallAttemptsAreCountedOncePerCallRefusedOnesToo`, `TestARetransmissionIsNoCallAttempt`, `TestAStrangersInviteIsNoCallAttempt` (`internal/render`, tag `integration`), then the whole integration suite.
- Open, on a pair: an upgrade with a call ringing without a provisional answer; the notices in a browser when a pair is made; the Grafana sums against a real Prometheus.
