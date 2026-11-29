# OSBC: the management plane (audit log, users and tokens, HTTPS API, host-side user commands)

## Description

Everything that changes the SBC has to go through one authenticated, authorised and audited door, which the GUI, the CLI and automation all
use. This ticket builds the first three slices of it ([API.md](docs/API.md)): a tamper-evident audit log, the identity layer (local users,
roles, API tokens), and the HTTPS server with its route table and OpenAPI document. The configuration routes (candidate, diff, commit with
rollback) are the next slice.

## Acceptance Criteria

- **Audit log** (`internal/audit`, `osbc-audit`): an append-only JSON-lines log in which every record carries the previous record's MAC and
  its own HMAC-SHA256; a record that is changed, removed, moved, duplicated or written in another form is found; a checkpoint shows a log
  cut short; the first record names the log; anchors kept elsewhere show a rollback; a crash leaves a log the service repairs; a failed
  write or fsync stops the log; verification is safe while the service writes; secrets are masked by whole words and by value; fields are
  printable only.
- **Identity** (`internal/auth`): PBKDF2-HMAC-SHA512 hashes (210000 iterations, upgraded at login), a password policy, fixed roles with
  permissions, login lockout counted per attempt (name and source, source, name), per-source concurrency and rate limits, sessions,
  API tokens (hash only, no higher than issuer and owner, ended by a password change), a store that checks who asks, one owner process.
- **API** (`internal/api`, `osbc-api serve`): HTTPS only (TLS 1.2+, HTTP/1.1), default-deny access list enforced at accept and again per
  request, one route table from which the OpenAPI 3.1 document is generated, strict JSON decoding, security headers, every route needing a
  token refuses an anonymous request and gives each role exactly its permissions (walked by tests), changes are refused while the audit log
  cannot take a record, refusals and failures are recorded within per-source and global budgets, nothing secret is returned or logged.
- **Host commands** (`osbc-api user create|reset|delete|list`): the first administrator and a reset for a locked-out one, with the service
  stopped, each an audit record.

## Work Implemented

- `internal/audit`, `cmd/osbc-audit`, `internal/auth`, `internal/api` (server, routes, schema, openapi, serve), `cmd/osbc-api`, `docs/API.md`,
  `docs/ROADMAP.md`.
- Security reviews: two of the audit log, three of auth and the API (a first, a verification, a final one); every real finding was fixed
  with a test first (about 80 findings in all, from canonical line forms and rollback to lockout races, token lifetime and audit flooding).
- Pitfall notes are in the vault (Kamailio items from the earlier work); the new traps here are in the tests.

## Testing Needed

- `make test lint` and `go test -count=1 -timeout 90m -tags integration ./...` (about 27 minutes).
- On a real host: generate the audit key (`osbc-audit keygen`), make the first administrator (`osbc-api user create`), start `osbc-api serve`
  on the management address with a real certificate, log in, change the password, create users and tokens, and verify the audit log
  (`osbc-audit verify`, `GET /v1/audit/verify`). Kill the service during writes and check that it restarts.
- Open (`docs/ROADMAP.md`): the configuration routes, the systemd unit and installer wiring, audit log rotation and forwarding, a
  kept anchor, client certificates, SSO, custom roles, a no-echo password prompt, the CLI and the GUI.
