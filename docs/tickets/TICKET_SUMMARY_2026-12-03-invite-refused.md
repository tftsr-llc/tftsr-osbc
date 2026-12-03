# Refused calls alarm

## Description

A call refused with a 503 because a trunk or a source went over its limit is a lost call, and nothing told the operator. The rate-limit refusals were not even counted.

## Acceptance Criteria

- The refusals over `trusted_invite_per_sec` and `global_invite_per_sec` are counted (`rate_refused_source`, `rate_refused_global`), with the counters table present in every configuration.
- `invite.refused` (major, `cac_refused`, `cps_refused`) and `invite.ratelimited` (minor, the two rate counters: a spoofed source can cause them) are raised when a counter rose, held 5 minutes, with a detail that stays the same while the run goes on, surviving a restart of the management service; emergency refusals stay their own alarm.

## Work Implemented

- `internal/render/kamailio.go`: the two counters; the stats table and `STAT_INC` are always rendered (a configuration without emergency, CAC, CPS or TLS trunks would otherwise fail to start with them).
- `internal/api/alarmsig.go`, `internal/alarm/alarm.go`, `docs/ALARMS.md`, `docs/MONITORING.md`: the alarm, a shared counter-rise helper.
- Live tests: the two flood tests assert the counters on real Kamailio.

## Testing Needed

- `go test -race ./...`, `make lint`, `make integration`.
- On an SBC: drive a trunk over its rate and see `invite.refused` rise and end after 5 minutes.

## Security review

Fixed: the flood counters are an alarm of their own and a minor one (a spoofed source in a UDP trunk range could keep a major alarm raised and hide real capacity refusals); the detail is steady during a run (no write to disk each poll); the counters restart at 2^30 and a negative counter is a reset (the script's integers may be 32 bits); catalogue text; tests for the hold while counters are unreadable, restarts, wrap, a counter first seen later, no status, the minimal configuration's counters table and that an unknown source spends no counter. Left as is: `tls_gate_refused` is `trunk.tls`; the size of a counter after a restart is exact only when it rose past its old value.
