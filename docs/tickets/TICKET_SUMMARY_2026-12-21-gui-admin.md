# Web interface, slices 3 to 5 (M3): users, tokens, audit, maintenance, recordings, upgrade, metrics

## Description
The web interface gets the pages an administrator and an operator need besides the configuration: users and API tokens, the audit log, maintenance (quiesce, force, take calls again), the switchover of a pair, the clock acknowledgement, and the recordings of calls.

## Acceptance Criteria
- Users: list, add, change role, reset password, delete; role change and delete ask first; the page reads the permissions again after a change of your own role.
- Tokens: list, issue, revoke; a new token is shown once and is forgotten on dismissal, on leaving the page and on logout; an answer that arrives after the page or session changed is not shown.
- Audit: newest 100 to 1000, filter, verify the chain; text from the log has control, direction and invisible characters removed and is length-capped.
- Maintenance: state in words (an unknown count is not zero); quiesce, take calls again, switchover and the clock acknowledgement each ask first; ending the remaining calls needs `END ALL CALLS` typed; emergency calls are named in every warning.
- Recordings: list, record by Call-ID (validated), end (asks first).
- Pages are shown by permission; the service still enforces every action.
- No inline script, no `innerHTML`; the static scan of the shipped files passes.

- Upgrade page: release, readiness checks, the steps; it has no control that starts an upgrade (decision: no remote root package install).
- Metrics page: the Prometheus text read with bounds (2 MB, 2000 families, 20000 samples), a filter, three status cards (up, down, not reported).

## Work Implemented
- `internal/gui/assets/ui/admin.js` (users, tokens, audit), `ops.js` (maintenance, switchover, clock, recordings), wiring in `app.js`, helpers in `lib.js` (`plain`, `filterRecords`, `detailText`, `maintenanceText`, `validCallId`, `ROLES`, `QUIESCE_CODES`, `FORCE_PHRASE`), `safePath` refuses `.` and `..`.
- Security review fixes: logout forgets the issued token and the audit filter, a stale token answer is dropped, role changes ask first, audit text is sanitised, a cancelled reset clears the typed password, confirm actions cannot stay stuck on an error.
- `ops.js` upgrade view, `metrics.js`, `api()` text mode, `parseMetrics`, `upgradeReadiness`.
- `docs/GUI.md`.

## Testing Needed
- `node --test internal/gui/lib_test.mjs` (26 tests), `go test ./internal/gui`, `make lint`.
- A real Chrome run (Playwright, against a mock service) of both flows: no console errors, dialogs or CSP violations.
- On the lab pair: the same flows against the real service once deployed (a quiesce must be undone at once, and only on the standby).
