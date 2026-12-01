# Independent code assessment: findings closed (security and stubs)

## Description
An independent assessment (WORK_SECURITY_FINDINGS.md, WORK_STUBS_FINDINGS.md) listed one high, three medium and two low security findings and two stub items. Each was checked against the code; this change closes what was real and adds a guard for what was already in place. (TLS alternates, F-02, is its own change.)

## Acceptance Criteria
- H1: each credential (a user's session, or one API token) can make at most 30 changes at once and one more each second; the next is refused with 429 `rate_limited` and `Retry-After`, audited; reads, logins, logouts and the revocation of a token are not counted; other credentials are not affected (a leaked API token cannot starve its owner's session or its own revocation).
- M3: every API response carries `Strict-Transport-Security`.
- M1: the release check that refuses the development vendor key (`make release-check`) runs automatically for every `v*` tag.
- M2/L2: every program start in non-test code carries `//nolint:gosec // <reason>`; a test fails on one without.
- L1: a damaged vendor key or an undescribable API type is an error reported at start (exit 1), not a panic.
- F-01: the unused `render.ErrUnsupported` is removed.

## Work Implemented
- `internal/api/server.go`: per-credential token bucket (`takeWrite`, `limitedWrite`), HSTS header; `internal/api/openapi.go`: 429 listed for limited writes; tests `writelimit_test.go`, `server_test.go`.
- `internal/api/schema.go`, `openapi.go`: `schemaOf`/`typeSchema`/`structRef`/`collect` return errors instead of panicking; test for an undescribable type.
- `internal/license/vendor.go`: `VendorKey()` returns `(key, error)`; callers `osbc-api`, `osbc-apply`, `osbc-license` stop with a message; tests.
- `.gitea/workflows/release-check.yml` (the tag must be a plain version tag before it reaches the Makefile) and a hygiene test; hygiene test for exec call reasons. (The finding that line `internal/ghimport/owner.go:146` lacks the comment was not correct: it has it.)
- `internal/render/kamailio.go`: `ErrUnsupported` removed. `docs/API.md` updated.

## Testing Needed
- `go test ./...`, `make lint`, `make integration`.
- On a test SBC: send 40 rapid writes with one token and see 429s with `Retry-After`; `curl -sk -D- https://host/v1/status` shows the HSTS header.
- Push a `v0.0.0-test` tag on a branch with the development key: the `release-check` workflow must fail.
