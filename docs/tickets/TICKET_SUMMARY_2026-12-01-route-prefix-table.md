# Route lookup by prefix table (lifts the 1000-route cap)

## Description
Route dispatch was a chain of one regex test per route (`$rU =~ "^[+]?<prefix>[0-9]*$"`), so a call cost a test for every route and the number of routes was capped at 1000. The routes are now a table of prefix -> trunk, looked up once for each distinct prefix length in use, longest first, so a call costs a handful of lookups however many routes there are. The cap is 7000.

## Acceptance Criteria
- Every number goes where the longest matching prefix says (one optional leading `+`, then digits only; anything else gets 404), proved on a running Kamailio against a Go model for 3000 generated routes plus overlapping hand-made ones (leading zeros, 32-digit prefix).
- The generated script does not grow with the number of routes; each trunk's setup (CAC, rate limit, TLS, media flags, failover) is written once.
- Up to the maximum number of routes starts and routes on a running Kamailio.
- A call that no route took is refused with 404 even if the dispatch fails inside.
- Mutated scripts (shortest prefix wins, `+` not stripped, non-digits accepted, longest length ignored) are noticed by the probe.

## Work Implemented
- `internal/render/routetable.go`: the table file (`/etc/kamailio/dbtext/osbc_routes`, the htable module's text-database format), generated and installed with the other files (`internal/deploy`, optional target `routes.dbtext`).
- `internal/render/kamailio.go`: `db_text` loaded before `htable`, `routes` table loaded from the file at start; `route[DISPATCH]` rewritten as lookups; fail-closed 404 after the dispatch.
- Why a file and not script statements: the script parser keeps each statement in private memory and ran out at about 1300 of them (first attempt, found live).
- `internal/config`: `MaxRoutes` 1000 -> 7000, bound by the 1 MiB configuration document (pinned by a test with the longest names).
- `test/siprobe/dial.go`: `dial=<numbers>` scenario with two trunks. Docs: `CONFIG.md`, `ROADMAP.md`.

## Testing Needed
- `make lint test`; `go test -tags integration -run 'TestEveryNumber|TestTheDispatchProbe|TestTheMostRoutes' ./internal/render/`; full `make integration`.
- On an installed SBC: apply a configuration with routes, restart Kamailio, place a call to a number covered by a long and by a short prefix.
