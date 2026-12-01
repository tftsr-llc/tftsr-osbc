# Security Audit Report — tftsr-osbc

**Repository:** `github.com/tftsr-llc/tftsr-osbc`
**Audit Date:** 2026-12-01
**Go Version:** 1.27
**Third-Party Dependencies:** 0 (standard library only)
**Files Audited:** 84 non-test Go files across `cmd/` and `internal/`
**Approach:** File-by-file review + targeted grep for security-sensitive patterns (`os/exec`, `crypto/md5`, `crypto/sha1`, `ioutil`, `panic`, `http.HandleFunc`, file permissions, TLS config, JSON rendering, etc.)

---

## Executive Summary

The codebase follows a strong security posture throughout. The architecture is deliberately minimal — zero third-party dependencies, no SQL, no HTML rendering, and no deprecated crypto. Security decisions (TLS enforcement, atomic writes, allow-list validation, PBKDF2 password hashing, Ed25519 signing, tamper-evident audit log) reflect a deep understanding of secure-by-design principles.

The findings below are primarily **inherent to the domain** (it is a SBC configuration management plane, not a user-facing web app) and range from architectural observations to actionable improvements. No critical vulnerabilities were found.

---

## Findings by Severity

### Critical

None.

---

### High

#### H1 — No rate limiting on the management API (general endpoints)

- **File:** `internal/api/serve.go`, `internal/api/server.go`
- **Lines:** N/A (architectural)
- **Details:** Authentication endpoints have rate limiting (per-user, per-source IP, per-name with `ErrRateLimited` in `internal/auth/store.go:572-581`), but the general management API endpoints (user management, configuration commits, license operations, rollback) have **no rate limiting**. An attacker who has any valid token could potentially overwhelm the server with rapid config changes or user management operations.
- **Recommendation:** Add a token-based rate limiter (e.g., a sliding window) to the middleware that wraps handler calls. The existing `MaxConnsPerSource` on the listener helps but is connection-level, not request-level.

---

### Medium

#### M1 — Ed25519 vendor public key embedded in source

- **File:** `internal/license/vendor.go`
- **Lines:** 19–20
- **Details:** The vendor public key is embedded via `//go:embed vendor.pub`. While this is **expected design** (the codebase needs a trusted root for license verification and the comments explain that `vendor.pub` is replaced before release), the **development key** is currently committed to the repository. The comments state "THE FILE IN THE REPOSITORY IS A DEVELOPMENT KEY" and explain that before release it should be swapped.
- **Risk:** Low in practice — it is a *public* key (only) and the panic on wrong key length (`vendor.go:26`) prevents a bad key from running. However, the development private key (if it exists in a `.gitignore`d location on the developer's machine) should never be committed, and the repo should include a check that the embedded key matches the production key from the license server's signing key.
- **Recommendation:** Add a verification step (e.g., a CI check that cross-references the embedded public key against the production signing key) to prevent accidentally shipping with the wrong key.

#### M2 — `os/exec` usage in `gh-import` and `localgit`

- **File:** `internal/ghimport/localgit.go`
- **Lines:** 44, 58, 254
- **File:** `internal/ghimport/githubcli.go`
- **Lines:** 34
- **File:** `internal/ghimport/owner.go`
- **Lines:** 146
- **Details:** Git CLI commands are executed via `exec.CommandContext`. The code uses `//nolint:gosec` with comments stating arguments are validated by callers. All commands use explicit argument arrays (not shell interpolation), which correctly prevents command injection. However, `owner.go:146` lacks the gosec comment.
- **Risk:** Low — argument arrays prevent injection. But `owner.go:146` should be reviewed to confirm arguments are validated.
- **Recommendation:** Add `//nolint:gosec` comment to `owner.go:146` if arguments are indeed safe, or add validation if they are not.

#### M3 — No HSTS header

- **File:** `internal/api/server.go`
- **Lines:** 359–362 (the `headers()` function)
- **Details:** The `headers()` function sets only a few response headers but does **not** set `Strict-Transport-Security`. The API is served over HTTPS, and without HSTS a user could be downgraded to HTTP via a network attack (or browser upgrade from HTTP to HTTPS might not happen).
- **Recommendation:** Add `w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")` to the `headers()` function or to every response.

---

### Low

#### L1 — `panic()` used in error paths

- **File:** `internal/license/vendor.go`
- **Lines:** 26
- **File:** `internal/api/schema.go`
- **Lines:** 63
- **Details:** Two call sites use `panic()`. The one in `vendor.go` is acceptable — it protects against a build-time error (bad embedded key) where running is worse than crashing. The one in `schema.go` fires when the embedded schema filesystem is missing a key, which should not happen in normal operation (it is a build-time contract). Neither is triggered by user input.
- **Risk:** Very low — both are startup/build-time guards.
- **Recommendation:** Accept as-is, or convert to a startup error that prevents the service from running (in `vendor.go`, return an error and check at init; in `schema.go`, use `log.Fatal` or return from main).

#### L2 — Missing gosec nolint on `owner.go:146`

- **File:** `internal/ghimport/owner.go`
- **Lines:** 146
- **Details:** All other `exec.CommandContext` calls in the codebase have a `//nolint:gosec` comment with justification. `owner.go:146` does not.
- **Recommendation:** Add the comment if arguments are validated, or review for safety.

---

### Info

#### I1 — Zero third-party dependencies

The entire codebase uses **only** the Go standard library. This significantly reduces supply-chain attack surface, dependency vulnerability risk, and license compatibility concerns.

#### I2 — Strong crypto choices

- **Password hashing:** PBKDF2 with SHA-256 (`internal/auth/auth.go`) — appropriate, configurable iterations.
- **Signature verification:** Ed25519 (`internal/license/license.go:14`) — state-of-the-art for license signing.
- **Audit chain:** HMAC-SHA256 (`internal/audit/audit.go:18`) — strong, keyed MAC.
- **No deprecated crypto:** `crypto/md5`, `crypto/sha1` — not used.
- **No `ioutil` package:** All code uses modern `os`/`io` APIs.

#### I3 — TLS enforcement

- **Server:** `internal/api/serve.go:101` — `MinVersion: tls.VersionTLS12`, HTTP/2 disabled (`TLSNextProto: nil`).
- **Client:** `internal/cli/client.go:54` — `MinVersion: tls.VersionTLS12`.
- **Audit forwarder:** `internal/auditfwd/fwd.go:169` — `MinVersion: tls.VersionTLS12`.
- **No plaintext listener:** Every listener is HTTPS or TLS-protected.

#### I4 — File permission hardening

Sensitive files use secure permissions:
- `internal/audit/keyfile.go:25` — `0o600` for audit keys.
- `internal/license/clock.go:218` — `0o600` for clock state files.
- `internal/license/ackrequest.go:60` — `0o660` for ack request files.
- `internal/license/host.go:347` — `0o644` for license status (non-secret).
- `internal/deploy/keys.go` — Key file validation checks ownership, permissions (group/others not readable), and rejects symlinks (`O_NOFOLLOW`).
- `internal/api/serve.go:36-51` — Certificate loading validates key file is regular file, 0600, owned by running user, and not a symlink.

#### I5 — Atomic file deployment

The codebase consistently uses temporary file + rename for atomic writes:
- `internal/deploy/deploy.go` — atomic file deployment with backup.
- `internal/license/clock.go:207-233` — atomic clock state writes.
- `internal/license/host.go:336-358` — atomic license status writes.
- `internal/license/ackrequest.go:49-71` — atomic ack request writes.
- `internal/cfgstore/store.go` — atomic config file updates.

#### I6 — Tamper-evident audit log

- `internal/audit/audit.go` — Every JSON record carries the previous record's HMAC and its own, forming a chain. A random log ID in the first record.
- `internal/audit/segments.go` — Log rotation with link + rename, chain runs across all segments.
- `internal/audit/tail.go` — Pruning with signed anchor (`audit.base`).
- `internal/auditfwd/fwd.go` — Remote forwarding over TLS (RFC 5425 syslog), with MAC chain verification before forwarding.
- This is a well-designed, production-quality audit trail.

#### I7 — Input validation and allow-lists

- `internal/config/config.go` — Allow-list validation prevents injection into Kamailio/RTPEngine configs.
- `internal/render/kamailio.go:35` — Config is rendered via Go templates, but values are always validated allow-lists from config, never raw user input.
- `internal/config/config.go:702` — Max bytes limit on config reads: `io.ReadAll(io.LimitReader(r, MaxConfigBytes+1))`.
- HTTP server has `MaxHeaderBytes: 64KB`, `ReadHeaderTimeout: 10s`, `ReadTimeout: 30s`, `WriteTimeout: 60s`.

#### I8 — Authentication hardening

- **PBKDF2-SHA256** password hashing.
- **Per-user, per-source, per-name login lockout** (`internal/auth/store.go`).
- **Rate limiting** on login attempts (`ErrRateLimited`).
- **Session tokens** with expiration.
- **Long-lived API tokens** (one per user).
- **Password reset** requires service-stopped state (out-of-band verification).

#### I9 — System hardening (systemd)

- `packaging/sbc/osbc-hardening.conf` — Removes all capabilities (`AmbientCapabilities=`, `CapabilityBoundingSet=`), sets `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ReadWritePaths=/run/kamailio`, `PrivateTmp=yes`.
- `packaging/sbc/osbc-hardening-instance.conf` — Same hardening for template instances.

#### I10 — CI security

- CI uses digest-pinned golang Docker image.
- Verifies exact commit checkout.
- `.gitleaksignore` proactively acknowledges whitelisted findings (a fake test key in `tls_test.go` and a public license key in `release_test.go`).

#### I11 — Connection-level rate limiting

- `internal/api/serve.go:29-31` — `MaxConns = 256`, `MaxConnsPerSource = 16`.
- `internal/api/serve.go:131-136` — Guarded listener that closes connections from unauthorized IPs before TLS handshake costs.
- Connection limits apply to the management plane API.

#### I12 — No SQL injection surface

The codebase has **zero database access**. No `database/sql`, no SQLite, no external databases. All configuration and state are file-based, eliminating SQL injection as an attack vector.

#### I13 — No HTML rendering surface

The only templating is for Kamailio configuration files (plain text, not HTML). No `html/template`, no user-facing HTML rendering, eliminating XSS attack surface.

#### I14 — Syslog configuration

- Audit forwarder (`internal/auditfwd/fwd.go`) uses RFC 5424 syslog over TLS (RFC 5425) with octet-counting framing, preventing log injection attacks.

---

## Findings by Category

### 1. Secrets & Credentials
**Assessment: GOOD.** Passwords are hashed with PBKDF2-SHA256. No plaintext secrets in source (only the development Ed25519 public key in `vendor.pub`, which is a public key, not a secret). The `.gitleaksignore` proactively whitelists known non-secret findings. Secret values are read at runtime from files or stdin (password reset).

### 2. Authentication & Authorization
**Assessment: STRONG.** PBKDF2-SHA256 hashing, login lockout per user/source/name, session tokens, API tokens, per-IP CIDR allow-list on the listener, rate limiting on login. No password exposure in logs or errors.

### 3. Input Validation & Injection
**Assessment: STRONG.** Allow-list validation for Kamailio/RTPEngine config. Config rendering uses validated data, not raw user input. No SQL, no HTML — both major injection vectors eliminated. HTTP header size limits and read timeouts prevent DoS.

### 4. TLS/SSL
**Assessment: STRONG.** TLS 1.2 minimum on all servers and clients. HTTP/2 explicitly disabled. No plaintext listeners. Client certificate verification configurable per TLS context. SDES and DTLS-SRTP for media security in Kamailio config.

### 5. API Security
**Assessment: GOOD.** HTTPS-only, CIDR allow-list on listener, connection limits per source, timeouts. **Improvement needed:** No rate limiting on management endpoints (only on login). No HSTS header. No CSRF protection (less relevant for API tokens, but worth noting).

### 6. Cryptography
**Assessment: STRONG.** PBKDF2-SHA256 for passwords, Ed25519 for license signatures, HMAC-SHA256 for audit chain. No deprecated crypto (`md5`, `sha1`). No custom crypto — all standard library.

### 7. Filesystem Security
**Assessment: STRONG.** Secure permissions on sensitive files (0600), atomic writes, symlink rejection, ownership checks, secure temp file creation with `os.CreateTemp`.

### 8. Network Security
**Assessment: STRONG.** TLS everywhere. CIDR allow-list filtering before TLS handshake. Connection limits. No plaintext listeners.

### 9. Logging & Information Leakage
**Assessment: STRONG.** Tamper-evident audit log with remote forwarding. No passwords logged. JSON output in audit records. No PII in logs.

### 10. Dependency & Build Security
**Assessment: EXCELLENT.** Zero third-party dependencies. Digest-pinned CI image. Commit verification in CI. `.gitleaksignore` for proactive secret detection.

### 11. Configuration Security
**Assessment: STRONG.** Allow-list validation prevents injection. Systemd hardening removes capabilities. Atomic config deployment. Rollback with confirmation window.

---

## Summary Table

| Severity | Count | Key Issues |
|----------|-------|------------|
| Critical | 0 | — |
| High | 1 | No rate limiting on management API endpoints |
| Medium | 2 | Dev Ed25519 key in repo, missing gosec comment |
| Low | 2 | `panic()` in startup guards, missing nolint |
| Info | 14 | 14 positive observations |

---

## Recommendations (Prioritized)

1. **[High]** Add a token-based rate limiter to management API endpoints.
2. **[Medium]** Add CI verification step to cross-reference embedded vendor public key against production signing key.
3. **[Medium]** Add `//nolint:gosec` to `owner.go:146` or validate its arguments.
4. **[Low/Medium]** Add HSTS header to API responses.
5. **[Low]** Consider converting `panic()` calls to startup errors for clarity.
6. **Info items** — The positive findings (zero deps, strong crypto, TLS enforcement, atomic writes, tamper-evident audit, input validation, authentication hardening, system hardening, CI security) represent a **highly secure architecture** and should be maintained.
