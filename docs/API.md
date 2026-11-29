# API (management plane)

Status: design (2026-11-29), built in slices; each slice is its own PR with tests first and a security review. The API is the only
entry point of the GUI, the CLI and automation, so the three always agree. Every change to the SBC goes through it, and every change is
audited.

## Principles

- **Go, standard library only** (no web framework), JSON over HTTPS. The management plane listens on the management NIC only, HTTPS only
  (TLS 1.2 minimum, a certificate from `/etc/osbc/tls`), with a default-deny access list of source networks.
- **One route table** in code is the source of truth: the OpenAPI 3.1 document is generated from it, and a conformance test fails when a
  served route is not in the document or the other way round. The document is served at `/v1/openapi.json`.
- **Nothing secret in a response or a log**: password hashes, token values after creation, TLS key material and license keys are never
  returned. Request bodies are size-limited and parsed strictly (unknown fields refused), like the configuration itself.
- **Fail closed**: an unknown role, a missing permission or an unreadable user store means the request is refused.

## Authentication

- **Local users** with a password (PBKDF2-HMAC-SHA512, 210000 iterations, a random salt per user; standard library), a role, and a flag
  `must_change_password` set on creation and after an administrator's reset: until the password is changed the only call that works is the
  change itself. A password policy (length 12 or more, not the user name, not on a short list of common passwords). **Lockout**: 5 failed
  logins lock the user for 15 minutes, counted per user and per source address, and the answer for an unknown user and a wrong password is
  the same (and takes the same time).
- **Tokens**: a login returns a short-lived bearer token (default 1 hour); an administrator can issue long-lived API tokens for automation
  (named, with a role no higher than the issuer's, shown once, stored only as a SHA-256 of 32 random bytes).
- Every request is authenticated before anything else; a token, a user or a role that cannot be resolved gets 401.

## Roles and permissions

Fixed roles first (custom roles later), each a set of permissions; a route names the permission it needs.

| Role | Can |
| --- | --- |
| `viewer` | read the running configuration, the status, the counters |
| `operator` | viewer, and edit the candidate configuration (not commit it) |
| `admin` | operator, commit and roll back the configuration, manage users and tokens, read the audit log |
| `auditor` | read the audit log and verify it; nothing else |

An administrator cannot remove the last administrator, cannot raise a user above their own role, and cannot read another user's tokens.

## Audit log

Append-only, tamper-evident, persistent (`/var/lib/osbc/audit/audit.log`, mode 0600, directory 0700, both owned by the service and opened
without following links). One JSON line per event: sequence number, UTC time, actor, role, source address, action, target, result (`ok`,
`denied`, `error`), a small detail map, the previous record's MAC (the first record carries a random id of the log instead) and the
record's own HMAC-SHA256 under a key file only the service reads. A line counts only if it is byte for byte what the service writes (a
second reading of a line, such as a duplicate or differently cased key, is refused). A second file holds a checkpoint (the last sequence
number and MAC, HMAC'd) so a log cut short is noticed.

- `osbc-audit verify` (and `GET /v1/audit/verify`) walks the chain and names the first record that does not fit. It may run while the
  service writes. The service itself refuses to extend a log that does not verify, except that it cuts off an unfinished last line that
  was never checkpointed (a crash in the middle of a write) and reports the repair.
- A write that fails is cut back off the file; a failed fsync, or a record written whose checkpoint could not be, stops the log until it is reopened (the event is reported as not safely logged), because the record's state is unknown or the checkpoint would fall behind. The checkpoint may be one record behind the log (a crash between the two); the service brings it up to date when it opens the log, and a reader or the service refuses a checkpoint further behind (an old checkpoint put back). A new log gets a checkpoint for record 0 that names the log's id, so a missing checkpoint is never normal. An unfinished last line is cut off when the service opens the log and recorded as an `audit.repair` event.
- Credentials are masked by detail name, by whole words (`password`, `token`, `key`, `secret`, `session`, `cookie`, `digest`, `psk`, `community`, `inline`, ... in `new_password`, `apiKey`, `secret-key`; not `ping_interval` or `keyword`) and by value (`password=...`, `Bearer ...`, an SDES `inline:` line). A masked value is gone for good (the mask is applied before the record's MAC). Only the detail map is masked: the action, target and source are the caller's to keep clean; a field with a control, format, bidirectional or other non-printable character is refused. **A failed login by a name
  that is not a user is recorded with `audit.Unknown(name)`, never as typed**: the name may be a password typed into the wrong box.
- Every login, failed login, lockout, permission denial, user change, token issue, configuration edit, commit, rollback and license
  change is an event.

**What it does not do.** Someone who holds the key can forge a log. Someone who can write the directory can put back an older log
together with its older checkpoint, or delete both and start a new log; nothing inside the directory shows that. Two things cover this:
an **anchor** (`osbc-audit head` prints the newest record's sequence number and MAC; keep it somewhere else, the remote collector for
instance; `osbc-audit verify -anchor SEQ:MAC` then shows a log that was rolled back past it or replaced), and forwarding every record to
a remote collector over TLS (the roadmap's syslog item). The log is not rotated yet and grows with every event, including failed
logins; verification reads all of it, so the verify route is for administrators and auditors only and is rate-limited.

## Configuration transactions

`candidate` and `running` configurations. Edits go to the candidate (validated by `config.Parse` and `Validate`, a failing document is
refused with the reason); `diff` shows candidate against running; `commit` renders, installs (`deploy.Install`: all or nothing),
reloads Kamailio and, if the reload or a health check fails, puts the previous files back; `commit-confirm` (commit that reverts by
itself after N seconds unless confirmed) is for changes that could cut the operator off; `rollback` returns to a stored earlier version
(the last 20 are kept).

## Resources (first set)

| Route | Permission | |
| --- | --- | --- |
| `POST /v1/login`, `POST /v1/logout`, `POST /v1/password` | none, token, token | |
| `GET /v1/status` | `status.read` | version, license edition, uptime, counters |
| `GET /v1/config`, `GET /v1/config/candidate`, `GET /v1/config/diff` | `config.read` | |
| `PUT /v1/config/candidate` | `config.edit` | |
| `POST /v1/config/commit`, `POST /v1/config/rollback` | `config.commit` | |
| `GET/POST/PATCH/DELETE /v1/users`, `/v1/tokens` | `users.manage` | |
| `GET /v1/audit`, `GET /v1/audit/verify` | `audit.read` | |
| `GET /v1/openapi.json` | none | the document |

## Slices

1. `internal/audit`: the tamper-evident log and its verifier.
2. `internal/auth`: users, password hashing and policy, lockout, tokens, roles and permissions.
3. `internal/api`: the route table, OpenAPI generation and conformance test, the server (TLS, access list, limits), the status and
   configuration resources with the transaction logic; `cmd/osbc-api`.
4. The CLI (`osbc-cli`) and the GUI are clients of this API; each is its own milestone.
