# OSBC: NENA i3 LogEvent library (slice 2 of i3 logging)

## Description

Self-contained package `internal/i3log`: typed LogEvents, JWS encoding (unsigned and Ed448), and an HTTP client for a Logging Service that classifies every outcome for the spool and sender of the next slice. Nothing in the configuration, the renderer or the services uses it yet.

## Acceptance Criteria

- Events for CallStart, CallEnd, CallSignalingMessage, LostQuery, LostResponse, LocationQuery, LocationResponse, Route, MediaStart and MediaEnd, with the required prologue (logEventType, timestamp RFC 3339 with offset, elementId, agencyId) and the applicable callId, incidentId, callIdSIP (exact case) and ipAddressPort. Builders refuse malformed values; size caps on bodies and events.
- Content that may hold a location or a SIP message is held only for the Logging Service; every print, log, JSON and text form is redacted; errors name fields, not values.
- Flat-serialization JWS, unsigned (`none`) and signed (`EdDSA`, Ed448) with `x5c` or `x5u` plus `x5t#256`; chain loading from files; algorithm chosen from the service's Versions answer.
- Client: `POST <base>/LogEvents`, `GET <base>/Versions`; 201 with logEventId; 434 and 438 re-read Versions and re-sign once; 460 to 463 quarantine; 5xx, 454, timeouts, authentication failures retry. HTTPS only unless an insecure flag, TLS 1.2 or later, optional client certificate, CA verification, no redirects, bounded answers, dial-time address check, per-request timeout and context.
- First third-party dependency (circl) licensed, pinned, listed and shipped with its license text.

## Work Implemented

- `internal/i3log` (`event.go`, `jws.go`, `signer.go`, `client.go`, `doc.go`) and tests, including fuzz tests and a fake Logging Service that follows the call generator's simulator.
- Dependency `github.com/cloudflare/circl` v1.6.5 (BSD-3-Clause) with `golang.org/x/crypto` and `golang.org/x/sys` (indirect); `go.sum`; `THIRD_PARTY_LICENSES.md`, `packaging/licenses/circl-LICENSE` and `x-crypto-LICENSE`; the hygiene test now compares the listed versions with `go.mod`.
- `docs/I3-LOGGING.md`.

## Testing Needed

- `go test -race ./internal/i3log ./internal/hygiene`, `make lint`, `go vet -tags integration ./...` (done).
- Against the call generator's simulator: `OSBC_I3LOG_LAB_URL=http://172.0.0.92:3100/Logging/v1 go test -run TestLabSimulator ./internal/i3log` (done: passed).
- Not tested: a real Logging Service, mutual TLS with a PCA-issued chain, `x5u` fetching by a real service, Appendix E field names (not read), a build of `osbc-sbc` with the new module (nothing imports the package yet), an offline build.
