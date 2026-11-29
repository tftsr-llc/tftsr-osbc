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

- **Local users** with a password (PBKDF2-HMAC-SHA512, 210000 iterations, a random salt per user; standard library; a hash made with
  another count is made again at the next login, and a stored count above ten times the standard is refused), a role, and a flag
  `must_change_password` set on creation and after an administrator's reset: until the password is changed the only call that works is the
  change itself (an API token of such a user is refused too). The password policy: 12 to 128 characters (not bytes), no control or
  separator characters, not the user name, not one character repeated, not a common password or a common word with a few characters added
  (`Password2024!`). The text is used as given: a client should send Unicode in NFC. At most 8 password checks run at once; the others wait.
- **Lockout.** An attempt is counted when it starts, so attempts in parallel cannot outrun the limit. Five attempts for one user name from
  one source address lock that pair for 15 minutes (so a stranger failing from their own address does not lock the administrator out), 20
  from one source address lock the address, and 100 for one name from all sources lock the name for everyone (a guess spread over many
  addresses). An unknown name is counted and locked like a known one, and the answer for an unknown name and a wrong password is the same.
  Attempts during a lock are refused without a check and do not extend it. A success clears the name-and-source count. Any address may also start at most 60 logins or password changes a minute, and 4 at a time, whatever the outcome. Counts are kept in
  memory: **restarting the service lifts every lock, which is the way out for an administrator locked out by a distributed guess**; only
  the host's operator can do it. The API layer must pass the client's real address, without a port (an IPv6 address as its /64 if it
  wishes), never a value the client chose; behind a proxy the address of the proxy would lock everybody together.
- **Tokens**: a login returns a short-lived bearer token (1 hour, at most 20 per user; the check and the session are one step, so a
  password changed while a login ran gives no session); an administrator can issue long-lived API tokens for automation (named, up to
  50 per user, 1 year at most, with a role no higher than the issuer's and the owner's, shown once, stored only as a SHA-256 of 32 random
  bytes; expired ones are dropped). **A password change or reset ends the user's sessions and API tokens**, because a token issued with a
  stolen password must not outlive it; automation that must survive rotations should use a user of its own whose password is not
  rotated. A demotion ends the tokens the new role does not include; deleting a user ends all of theirs.
- **Who may do what is checked in the store**, not only by the route: creating, resetting, demoting, deleting users, issuing, listing and
  revoking tokens need `users.manage` (and a finished password change), and the actor must hold the role it hands out and the role of the
  user it touches. `auth.System` is the principal of the installer and of commands run on the host.
- The users and tokens are one file (`/var/lib/osbc/auth/auth.json`, mode 0600, directory 0700, written by temporary file and rename)
  owned by one process at a time (a lock file); a link, a file others can use or a file with an invalid entry is refused.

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

## Resources

Errors are `{"error": {"code": "...", "message": "..."}}` with the status that fits (400 invalid, 401 unauthorized, 403 forbidden,
404 not_found, 409 exists or last_admin, 413 too_large, 415 unsupported_media_type, 429 locked or too_soon, 503 audit_unavailable). A request
body must be `application/json`, at most 1 MiB, one value, with no unknown field. Every response is `no-store`, `nosniff`, with a
`default-src 'none'` content security policy. The routes are in one table in `internal/api/routes.go`; the OpenAPI document served at
`/v1/openapi.json` is generated from it, and tests walk the table: every route that needs a token refuses an anonymous request, every route
gives each role exactly the permissions it names, and the document and the table list the same operations.

| Route | Needs | |
| --- | --- | --- |
| `GET /v1/openapi.json` | nothing | the document |
| `POST /v1/login` | nothing | `{username, password}` gives `{token, expires, role, must_change_password}`; audited |
| `POST /v1/logout`, `GET /v1/me` | a token | `me` says who the token is and its permissions |
| `POST /v1/password` | a session token (also while the password must be changed) | `{old_password, new_password}` gives a new session; ends the user's other sessions and API tokens |
| `GET /v1/status` | `status.read` | version and time |
| `GET /v1/users`, `POST /v1/users`, `PATCH /v1/users/{name}`, `POST /v1/users/{name}/reset`, `DELETE /v1/users/{name}` | `users.manage` | |
| `GET /v1/tokens`, `POST /v1/tokens`, `DELETE /v1/tokens/{id}` | `users.manage` | a token is shown once, at creation |
| `GET /v1/audit?limit=`, `GET /v1/audit/verify` | `audit.read` | verify reads the whole log and is limited to one run every 5 s |

Every call that changes something is refused with 503 while the audit log cannot take a record (nothing is changed that cannot be
recorded), and answers 500 `audit_failed` if the record cannot be written after the change. **What is recorded, and what is bounded.** A successful login and every change that was carried out are always recorded. Refusals and
failures are recorded within budgets a minute, one per kind, each with a limit per source (or per actor) and a global one, so that one
caller cannot hide another's records behind its own flood: requests refused before authentication (a source outside the access list, an
invalid token) 10 per source and 40 in all; failed logins 10 per source and 40 in all; refusals and failures of authenticated callers 30 per
actor and 120 in all; audited reads that succeeded (listing users, tokens, the audit log) 60 per actor and 240 in all. What is left out is
counted and written as one `access.denied.suppressed` record (with its `kind` and the loudest `top` source or actor), when the next
minute starts, every minute, and when the service stops. A logout by an API token changes nothing and is not recorded. Every record of an
authenticated call says which credential made it (`via`: `session` or `api`) and, for an API token, which one (`tid`), so an API token
minted for another user can be traced to whoever issued it (the issuance record has `issued_tid`). The target in a record is the name as
given when it is plain text of up to 64 characters, and a stand-in otherwise. A login by a name that is not a user is recorded under
`unknown:<12 hex digits>`, which is keyed with the audit key (never the name, never a plain hash of it: the name may be a password typed
into the wrong box, and a plain hash could be tested against a password list by whoever reads the records). Reading the audit records and
verifying the log each read the whole log, so they are limited to one run a second and one every 5 s. Every 429 says when to try again
(`Retry-After`: 900 for a lock, 2 for too many logins at once, 60 for more than 60 in a minute from one address, 1 or 5 for the audit reads). Times that are stored or compared after a restart (a user's dates, the end of a session or a token) are wall-clock times without a monotonic reading; the windows of locks, rates and budgets keep it, so a wall clock that steps cannot stretch or cut them. An access list that contains a wide IPv6 range (down to /32) lets whoever holds many /64s of it fill the per-address counters and be refused as a group until they empty; keep the list to the management network.

**The listener.** A connection from outside the access list is closed as soon as it is accepted, before any TLS handshake; at most 256
are open at once and 16 from one address (an IPv6 address by its /64); only HTTP/1.1 is spoken (no multiplexed streams); and a request from outside the list is refused again at the HTTP layer.
`-allow` refuses a network wider than /8 (IPv4) or /32 (IPv6), and `-listen` must be an address of the host (never a wildcard, in any
spelling, nor a name). On a stop the service waits up to 30 s for the requests still running before it closes the stores.

## Running it

`osbc-api serve -listen ADDRESS:PORT -cert FILE -key FILE -allow NET[,NET...]` (HTTPS only, TLS 1.2 or newer, the key file mode 0600 or
0640 owned by the service; `-listen` names one address, never a wildcard; `-allow` is required, the management plane answers nobody by
default). State is under `/var/lib/osbc` (`auth/auth.json`, `audit/`), the audit key in `/etc/osbc/audit.key` (`osbc-audit keygen`).
The first administrator and a reset for one who is locked out are made on the host, with the service stopped (the stores belong to one
process at a time), the password on standard input:

    printf '%s\n' "$PASSWORD" | osbc-api user create -name alice -role admin
    printf '%s\n' "$PASSWORD" | osbc-api user reset -name alice
    osbc-api user list

Each is an audit record (`cli.users.*`, by `host:<user>`), and the user must change the password at the first login.

## Slices

1. `internal/audit` and `osbc-audit`: the tamper-evident log and its verifier (done).
2. `internal/auth`: users, password hashing and policy, lockout, tokens, roles and permissions (done).
3. `internal/api`, `cmd/osbc-api`: the route table, OpenAPI generation, the HTTPS server, login, users, tokens, audit, status (done).
4. The configuration transactions (candidate, diff, commit with rollback, commit-confirm) as routes of the same table.
5. The CLI (`osbc-cli`) and the GUI are clients of this API; each is its own milestone.
