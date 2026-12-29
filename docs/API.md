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
- **Single sign-on** (OpenID Connect, LDAP/AD: [SSO.md](SSO.md)): a user the provider vouches for gets a session with the role the provider's groups map to, named `oidc:<user>` or `ldap:<user>`, not stored in the user store, with no password and no API token here. Local users and the local administrator always work.
- The users and tokens are one file (`/var/lib/osbc/auth/auth.json`, mode 0600, directory 0700, written by temporary file and rename)
  owned by one process at a time (a lock file); a link, a file others can use or a file with an invalid entry is refused.

## Host routes of the fence form

- `GET /v1/host/bmc-guid` (`files.manage`): the system GUID of this node's own BMC, read locally (`ipmitool mc guid`).
- `POST /v1/host/bmc-guid-network` (`files.manage`, audited): the system GUID of the peer's BMC, read over the network with IPMI lanplus. Body: `address` (one unicast IP address), `user`, `credentials_file` (a `.cred` file uploaded to `/etc/osbc-ha/`), `cipher_suite` (3 or 17; 17 when left out). Answer: `{"guid": "..."}`. 400 for a value that is not allowed, 404 when the host has no network helper, 422 with the helper's reason (the file is not uploaded, the BMC did not answer, the BMC says no identity). The password is never in a request, an answer, an error or the audit record. See [GUI.md](GUI.md).

## Roles and permissions

Fixed roles first (custom roles later), each a set of permissions; a route names the permission it needs.

| Role | Can |
| --- | --- |
| `viewer` | read the running configuration, the status, the counters, and the call history with the numbers masked (`cdr.read`) |
| `operator` | viewer, and edit the candidate configuration (not commit it); see which calls are recorded (`recordings.read`); see the call history with the numbers in full and export it (`cdr.export`); start a SIP trace and read it (`trace.manage`) |
| `admin` | operator, commit and roll back the configuration, manage users and tokens, set up single sign-on (`sso.manage`), read the audit log, quiesce the SBC (`maintenance.manage`), start and end the recording of a call (`recordings.manage`), download what the console made (`console.files`), make and download the encrypted support bundle (`support.manage`), everything of the call history (`cdr.read`, `cdr.export`) |
| `auditor` | read the audit log and verify it, and see whether the SBC is quiesced; nothing else |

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
an **anchor** (`audit anchor` in the console, `osbc-audit head` on a development host, prints the newest record's sequence number and MAC; keep it somewhere else, the remote collector for
instance; `osbc-audit verify -anchor SEQ:MAC` then shows a log that was rolled back past it or replaced), and forwarding every record to
a remote collector over TLS (below). Verification reads all of the log, so the verify route is for administrators and
auditors only and is rate-limited.

**Forwarding.** With `-syslog-addr HOST:PORT` the service sends every record to a collector as an RFC 5424 message over TLS with
octet-counting framing (RFC 5425; facility 13, severity 6 for ok, 4 for denied, 3 for error; application `osbc-audit`; the message id is the
action; the timestamp has microseconds; the structured data element `osbc@68265` carries `seq`, `prev` and `mac` first, then `actor`, `role`,
`source`, `target`, `result` and `detail` (the details as one JSON object, so no name is cut or lost; an empty field is left out), so the
collector can check the chain links itself). The collector's certificate is always verified (against `-syslog-ca`, or the system's
CAs, for `-syslog-server-name` or the host of the address); `-syslog-cert` and `-syslog-key` present a client certificate. The audit log is the
spool: the position that was sent (sequence number and MAC) is kept in `forward.state` (0600), sealed with the audit key (a position
moved by hand, to hide records from the collector, is refused), a restart or a collector that was away for a
week continues from there, each record is checked against its MAC and the chain before it is sent, and a log that was changed behind the
forwarder stops the forwarding at the change. A state that is ahead of the log (the log was rolled back or replaced) stops it too. Records a
prune removed before they were sent are skipped and recorded as `audit.forward.gap`. Syslog over TLS has no acknowledgement: a batch counts as sent
when the connection is still alive 250 ms after it was written and, on Linux, the kernel's send queue for it is empty (the collector's TCP has
acknowledged the bytes; up to 15 s are waited for that), so a collector that closes with data in flight can cost records that the next
connection resends (the sequence number identifies duplicates). `GET /v1/status` shows `audit_forward` (`acked`, `head`, `connected`,
`failing`); the reason is in the service's output. When the service stops, the forwarder runs until the stop record is written and then
sends what is left in one last bounded pass (10 s); a write that is blocked is interrupted. `osbc-audit prune` keeps the segments with records
the collector has not got (read from `forward.state`) unless `-force-unforwarded` is given.

**Rotation and retention.** The log is a chain over several files: the active `audit.log` and the rotated segments
`audit-<first sequence number>.log`. At 32 MiB the active file becomes a segment (a hard link, then a rename, so `audit.log` always
exists and a crash in between is repaired at the next start) and the chain goes on: the first record of a file carries the MAC of the last
record of the file before it, so a segment that is changed, removed, moved or renamed breaks the verification like a changed record. A
rotation that fails (disk full, a file in the way) never fails an event; the active file grows past its limit and `GET /v1/status` shows
`audit_rotation_failing`. Records are never deleted by the service. `osbc-audit segments` lists the segments and
`osbc-audit prune -keep N -yes` (the service stopped, the log verified first) removes the oldest ones for good: copy them elsewhere
first. A prune writes a signed base (`audit.base`: the last record removed) first, so the rest of the chain still starts at something
only the key can sign; a log whose old segments were removed without it does not verify, and an anchor on the newest removed record
still finds the log.

## Configuration transactions

There is one **running** configuration (what the services run), at most one **candidate** that people edit, and a **history** of the last 20
committed versions (`internal/cfgstore`; documents are kept by their SHA-256 in private files, the state in one file written atomically, one
process owns the directory).

- **Edit.** `PUT /v1/config/candidate` takes `{revision, config}`; the document is read strictly (no unknown field at any depth) and must
  pass the configuration's own validation. `revision` is the one read last (0 for the first edit): two editors cannot overwrite each other
  unseen, the second gets 409 `conflict` and reads again. `DELETE /v1/config/candidate?revision=N` discards it.
- **Diff.** `GET /v1/config/diff` is a unified diff of the canonical forms of the candidate and the running configuration (empty when they
  are the same).
- **Warnings.** `GET /v1/config`, `GET` and `PUT /v1/config/candidate`, `GET /v1/config/diff`, `POST /v1/config/import`, `commit` and `rollback` answer with `warnings`, always a list:
  `{"code","level","text","do"}`, what is legal in that configuration but worth a person's eye ([CONFIG.md](CONFIG.md#warnings), [CONFIG.md](CONFIG.md#warnings)). `level` is `warning` (asks for a change) or `note`; `code` keeps its
  meaning, the words may change. They never refuse a request. `GET /v1/overview` and `GET /v1/status` have `config_warnings`, the ones of level `warning` of the running configuration, absent when there is none.
- **What it does to the calls.** `GET /v1/config/impact` (the candidate; `?version=N` a rollback to that version) answers `restarts_signalling`, `ends_calls`, `calls` (`up`, `set_up`, `urgent`, `one_way`, with their `time`; absent when not known) and `text`, the same in words. It is for the person who decides and refuses nothing.
- **Commit.** `POST /v1/config/commit {revision, confirm_seconds?}` makes the candidate live through the applier and records a version.
  The applier (the root helper osbc-apply, asked through the spool; the service itself has no privileges) renders the files (a configuration that needs a license the host lacks is refused, 402 `not_licensed`), installs them all
  or nothing, runs `kamailio -c`, and **restarts** the signalling service, because Kamailio does not reload its script: calls that are up go on, a
  call that is being set up is waited for (20 s; an emergency call has 60 s of its own; 150 s in all) and then cut with 503 ([KEEP-CALLS.md](KEEP-CALLS.md)). The answer has `restart` (`kept`, `lost`, `silent` (those of `kept` that go on without audio), `cut`, `cut_urgent`, `waited_seconds`) and `calls_text`, the same in words. If the check or the restart fails, the previous files are put back and the service restarted on them, the answer
  is 422 `apply_failed` with the command's output, and the candidate stays for another try. A configuration that changes no file restarts
  nothing. One commit at a time.
- **While a 911 call rings** a commit or rollback that restarts the signalling service answers 409 `ringing_911` and changes nothing; `confirm_ringing: "CUT THE RINGING 911 CALL"` in the request has it made all the same (audit detail `confirmed_911`). A revert of an unconfirmed commit waits instead: `revert_error` of `GET /v1/config/versions` says so, the audit action is `revert.waits` and the alarm `config.revert.waits` is raised ([KEEP-CALLS.md](KEEP-CALLS.md#while-a-911-call-rings)). A confirmation meanwhile waits for the try in hand for 50 seconds at most (15 when the network is confirmed too), else 409 `busy` (give it again; the next try is held off for 3 minutes); for an interrupted change, which has nothing to confirm, `network revert anyway` in the console ends the wait.
- **A change of `interfaces`** (the links of the host and their roles, [NETWORK.md](NETWORK.md)) **is refused unless the commit has `confirm_seconds`** (422): it can cut the SBC off, and the confirmation also confirms the host's network, which is otherwise reverted by a timer outside the service and at boot. The first configuration, with nothing to go back to, is exempt.
- **Commit with confirmation.** With `confirm_seconds` (10 to 3600) the commit goes back by itself, as a new version, unless
  `POST /v1/config/confirm` comes in time: for a change that could cut the operator off. It is kept across a restart of the API (a service
  that was down past the deadline reverts at its start), and a revert that fails is tried again every 30 s, three times at most: then it is given up, the SBC stays on what it runs, and the audit log says why (`config.revert.failed`, `config.revert.abandoned`; a version taken from the active node of a pair is `config.replica.applied`, one that could not be made to run is `config.replica.failed`, and one whose outcome is not known is `config.replica.uncertain` (told once for each reason, and at most one a minute, with the count of those left untold); readers of the history see only that a revert failed, the command output is in the audit record). A confirmation that arrives while a change is being applied is refused (409 `busy`), never answered with a success that is not true.
  While one waits, no other commit or rollback is accepted.
- **Services that were left on other files.** A restart that failed and could not be taken back (a 911 call rang, or the restart on the previous files failed too) leaves the alarm `config.services.stale`. Nothing restarts them by itself; the next `commit` or `rollback` does, a rollback to the running version too. When the media relay is one of them and calls are up, that answers 409 `audio_at_risk` first, as any restart of the relay ([KEEP-CALLS.md](KEEP-CALLS.md#while-a-911-call-rings)).
- **Interrupted changes.** The intent to change the running configuration is saved before the applier runs. If the API died in between, the next start puts the services back on the recorded configuration and records `config.commit.interrupted`; the candidate is kept. A stop of the service waits (up to 11.5 minutes) for a change being applied.
- **Limits.** A candidate whose stored form is larger than 1 MiB is refused (400), because the store could not read it back; a key given twice in the configuration is refused, as `osbc-render` refuses it. A commit and a rollback may take minutes (the check, the restarts of Kamailio and the media relay, and the restarts back on failure: up to 10 minutes), so their responses have a 12 minute write deadline. The commands are run by absolute path (`/usr/sbin/kamailio`, `/usr/bin/systemctl`). If the check or the restart fails, the files are put back exactly as they were (files that did not exist are removed again), including on a machine that had only the distribution's files.
- **Rollback.** `POST /v1/config/rollback {version}` makes an earlier version the running configuration again, as a new version; the
  candidate is left alone.
- **History.** `GET /v1/config/versions`: number, time, who, note and digest of each, with the commit that waits for its confirmation.
- **Export and import.** The exchange document (`internal/configdoc`) is `{"format":"osbc-config","version":1,"exported_at":...,"sections":[...],
  "host_bound":[...],"config":{...}}`: the configuration, or the chosen sections of it, in an envelope that carries a version. Every section
  the document lists has an entry in `config`; an empty one is written out (`"emergency": null`, `"tls_contexts": []`), so a trimmed or
  truncated document cannot silently empty a section (an entry that is missing is refused). The configuration holds paths to key files and no
  key material, so an export holds no secret (a test fails when a field whose name could hold one is added without a review).
  `GET /v1/config/export` gives the running configuration as a document (`?source=candidate` the candidate; `?sections=trunks,routes` only those
  sections, `listen rtpengine trunks proxy_sets routes timers security tls_contexts interfaces emergency ha logging`; any other query is refused) and is an audit record
  (`config.export`: who, `source`, `sections`; never the configuration), recorded within a budget of its own (see the audit budgets below). `POST /v1/config/import {revision, document, dry_run,
  include_host_bound}` reads a document strictly (an unknown or repeated key, a wrong type in any section it carries, a `host_bound` that is not
  what its sections imply, a section it does not know, a version newer than the build reads, a result that fails validation, a document over the
  limit of 2 MiB (the request body may be up to 4 KiB larger, for its own fields) are all refused with the reason, and nothing changes), merges the sections the document names into the stored
  candidate (the running configuration when there is none; the sections it does not name are kept), and answers `applied`, `skipped`,
  `cleared` (applied sections that had content and that the document empties), `changed` and the `diff` against the running configuration.
  The base is read and the result written under one lock, so the result is built on what it replaces. Without `dry_run` the result
  becomes the candidate (`revision` must be the candidate's current one, as for an edit; 409 otherwise); **it never commits**, so the commit,
  commit-confirm and rollback described above are the way to make it live and to get back. The API does not require a dry run first; the
  interactive CLI does one. The host-bound sections (`listen`, `rtpengine`, `interfaces`: the addresses, sockets and network links of one host) are left alone, and listed
  in `skipped`, unless `include_host_bound` is set, so a configuration cloned for another SBC does not take over the first one's addresses; a
  document whose every section is left alone is refused (400), so no candidate is written for nothing. Documents of an older version are
  migrated on import; a document of a newer one is refused with a request to upgrade first. Importing is a `config.edit` operation and
  audited (`config.import`: who, `dry_run`, the sections `applied`, `skipped` and `cleared`, the first 12 digits of the result's digest,
  `changed_lines`, the new `revision`; never the document).
- **Audit.** Every edit, discard, commit, confirmation and rollback is a record: who, the digest (first 12 hex digits, `doc`, `before`,
  `after`), the revision, the version, the number of lines the commit changed, and the result (a failed commit is a record with its reason).

Permissions: reading is `config.read` (viewer), editing `config.edit` (operator), committing, confirming and rolling back `config.commit`
(administrator). The configuration holds paths and names, never key material, so reading it is not a secret.

## Resources

Errors are `{"error": {"code": "...", "message": "..."}}` with the status that fits (400 invalid, 401 unauthorized, 403 forbidden,
404 not_found, 409 exists, last_admin or standby, 413 too_large, 415 unsupported_media_type, 429 locked, too_soon or rate_limited, 503 audit_unavailable). A request
body must be `application/json`, at most 1 MiB, one value, with no unknown field. Every response is `no-store`, `nosniff`, `Strict-Transport-Security` (one year, subdomains too), with a
`default-src 'none'` content security policy. **Changes are limited per credential**: each session (of an account) and each API token may make 30 changes (every request that is not a read, except a logout, the revocation of a token and the login, which has its own limits) at once and then one more every second; the next is refused with 429 `rate_limited` and `Retry-After`, and the refusal is audited (within the budget of refusals). Reads are not counted, and one credential's changes do not use up another's (a leaked API token cannot starve its owner's session or its own revocation). The routes are in one table in `internal/api/routes.go`; the OpenAPI document served at
`/v1/openapi.json` is generated from it, and tests walk the table: every route that needs a token refuses an anonymous request, every route
gives each role exactly the permissions it names, and the document and the table list the same operations.

| Route | Needs | |
| --- | --- | --- |
| `GET /v1/openapi.json` | nothing | the document; its `externalDocs.url` is the offer of the source |
| `GET /v1/source` | nothing | the server's version and the offer of its source (`source.license`, `source.url`; AGPL-3.0-only, section 13): every user is offered it, whatever the role, a forced password change or no login at all |
| `POST /v1/login` | nothing | `{username, password}` gives `{token, expires, role, must_change_password}`; audited |
| `POST /v1/logout`, `GET /v1/me` | a token | `me` says who the token is and its permissions (and `realm`, `oidc` or `ldap`, for a user who signed in through single sign-on) |
| `GET /v1/sso/providers` | nothing | the sign-ins that are on besides the local one (`providers`: `id` oidc or ldap, `name`), for the login page |
| `GET /v1/sso/oidc/start`, `GET /v1/sso/oidc/callback` | nothing | the browser's way through an OpenID Connect sign-in: 302 to the provider with the cookie `osbc_sso`; the callback (query `state`, `code`) answers 302 to `/#sso=<one-time code>` or `/#sso_error=<denied, no_role, unavailable, disabled, busy, failed>`; the callback is audited |
| `POST /v1/sso/exchange` | nothing | `{code}` gives `{token, expires, role, must_change_password}` like a login; the code works once, for 60 s; 401 `invalid_code`; audited |
| `POST /v1/sso/ldap/login` | nothing | `{username, password}` as `login`, checked at the directory: 401 `invalid_credentials`, 403 `no_role`, 429 `locked` (counted like local logins), 503 `sso_unavailable`, 404 when LDAP is off; audited |
| `GET /v1/sso/settings`, `PUT /v1/sso/settings`, `POST /v1/sso/test` | `sso.manage` (admin) | the settings (`oidc`, `ldap`, `secret_dir`; secrets are file names only, a field that is not a setting is refused), replaced as a whole (ends the sessions of single sign-on; 400 `invalid` names the mistake); `test` with `{provider: oidc or ldap}` gives `{ok, message}` without logging anyone in; all audited. See [SSO.md](SSO.md) |
| `POST /v1/password` | a session token (also while the password must be changed) | `{old_password, new_password}` gives a new session; ends the user's other sessions and API tokens |
| `GET /v1/overview` | `status.read` | the state of this node at a glance: `signalling` (`state`: `up`, `down`, `stopping` while it waits for calls before a stop, `starting`, `not here`, `unknown`), `media_relay`, `calls`, `taking_calls` (`yes`, `no`, `unknown`, or `emergency_only` while the service waits before a restart and tells other callers to come back), `refusing_code`, `memory_percent`, `ports_percent`, `alarms`, `config_warnings` (the warnings of the running configuration that ask for a change) and `ha`. `ha` is `{"configured": false}` on a node that is not in a pair; in a pair it is the whole pair as this node sees it (see below). |
| `GET /v1/status` | `status.read` | version and time, the host license (`license`, when known: `state` free, active, grace, expired, support_ended, build_grace, build_not_covered or clock_locked, `edition`, `max_sessions` or `unlimited`, dates, `updates_until` and a `notice` for the states that need one, and `time_sources` (`state` unexpected, missing or not_checked, and `offending`, the directives of the chrony configuration that name a source that is not allowed; present only for a license that depends on the clock, and only when something is wrong), `clock` (`mode` ok, rollback or locked, `behind_seconds`, `grace_used_seconds`, `since`, `grace_ends`, `tampered`, `no_lock` (the clock decides no licensed feature on this host, because the license is perpetual or there is nothing licensed to take: nothing is switched off, and there is no `grace_ends`), `acked_at`, `acked_by`; present while the clock is not fine or was acknowledged; see [LICENSING.md](LICENSING.md#clock-rollback))), audit forwarding and rotation, and `source` (`source.license` `AGPL-3.0-only` and `source.url`, as `GET /v1/source` gives it) |
| `POST /v1/license/clock/ack` | `license.manage` (admin) | asks for a clock rollback (or a lock, or a grace that was used) to be acknowledged (202); 409 `nothing_to_acknowledge` when the clock is fine and no grace is used, 404 when the host has no guard, 503 `license_state_unknown` while the published license state is stale or missing, 429 within 30 s of the last request; audited with the mode and `behind_seconds`; carried out within a minute by the root publisher |
| `GET /v1/users`, `POST /v1/users`, `PATCH /v1/users/{name}`, `POST /v1/users/{name}/reset`, `DELETE /v1/users/{name}` | `users.manage` | the list has `users` and `external` (users of single sign-on seen since the service started, with `realm`, `role` and `role_source`); a name with a colon is an external user: 409 `external_user`; on the standby of a pair every change here, the token routes and `POST /v1/password` answer 409 `standby` (users, passwords and tokens are the active node's and are replicated to the standby with the login sessions, so a token works on both nodes: see [HA-REPLICATION.md](HA-REPLICATION.md)) |
| `GET /v1/users/{name}/ssh-keys`, `POST /v1/users/{name}/ssh-keys`, `POST /v1/users/{name}/ssh-keys/remove` | a session of the user themselves, or `users.manage` | the SSH keys with which the user opens the [console](CONSOLE.md) of the SBC, with their role. Body of the add: `key` (one public key: ed25519, ECDSA, RSA from 3072 bits, or their `sk-` forms), `name`, and `password` (the caller's own) when it is their own account: a wrong one is 403 `wrong_password` and counts as a failed login. The remove takes `fingerprint`. A private key, options in the line or a certificate is 400 and never kept; a key that some user or `osbcadmin` has is 409 `key_taken`; at most 5 for a user; a user of single sign-on has none (409 `external_user`). An API token can list keys, never add or remove one. Audited with the fingerprint; raises `auth.users.changed`. `GET /v1/users` has the number of keys (`ssh_keys`) |
| `GET /v1/console/keys`, `POST /v1/console/keys/remove` | `users.manage` | the SSH keys of `osbcadmin` on this node: `type`, `comment`, `fingerprint`, `added`, `added_by`, `last_use`, `user` (a user who has the same key: it opens the console as `osbcadmin`). The remove takes `fingerprint`, needs a session (never an API token) and waits for the helper of the console: 409 `key_kept` for the last key while `osbcadmin` has no password, 504 `console_silent` when there is no answer. Audited; raises `auth.users.changed`. There is no way to add one here |
| `GET /v1/console/files`, `GET /v1/console/files/{name}` | `console.files` (admin) | the captures and encrypted backups that the [console](CONSOLE.md) of this node made in the last day, and one of them as a file (`application/octet-stream`), at most 10 MB a second; 404 `not_found`; 409 `busy` while another download runs; 429 `rate_limited`, counted like changes; audited with the SHA-256, and refused when the audit record cannot be written |
| `GET /v1/tokens`, `POST /v1/tokens`, `DELETE /v1/tokens/{id}` | `users.manage` | a token is shown once, at creation |
| `GET /v1/dashboards` | `status.read` | the prebuilt Grafana dashboards built into the program (`dashboards`: `uid`, `title`, `description`, `tags`, never the dashboards themselves) and `grafana_url` (the running configuration's `monitoring.grafana_url` in canonical form; absent when none or when it is not a plain address) |
| `GET /v1/dashboards/{uid}` | `status.read` | one dashboard as the JSON file to import into Grafana (`application/json`, `Content-Disposition: attachment`); the uid may be written with `.json` after it; only a shipped uid answers, anything else is 404 `not_found` |
| `GET /v1/metrics` | `status.read` | the state of the SBC as Prometheus metrics (text, not JSON); see [MONITORING.md](MONITORING.md) |
| `GET /v1/metrics/history` | `status.read` | the charts of one dashboard as numbers over time, from the history this service keeps in memory since it started. Query: `dashboard` (a uid of `GET /v1/dashboards`) and `range` (`1h`: 15-second points, at most 240; `24h`: 5-minute averages, at most 288), each once and no other parameter: 400 `invalid` otherwise. The answer has `dashboard`, `title`, `range`, `step_seconds`, `now` (seconds since the epoch) and `panels`: for each, `id`, `title`, `unit` (`count`, `percent`, `per_second`, `per_hour`, `seconds`, the states `updown`, `yesno`, `active`, `failing`, or `text`), `kind` (`line` or `stat`), `text` (a text tile) and `series`, each with `name`, `t` (seconds, growing) and `v` (numbers, `null` where there was none). `demo_until` (seconds since the epoch; absent when none) says that the history up to that time is generic example data and not measured (`monitoring.demo_history`: see [MONITORING.md](MONITORING.md#the-demo-history)); it is given only while that time is inside the last 24 hours. A series with no point in the range is left out. The history is in memory and starts empty with the service; see [MONITORING.md](MONITORING.md#built-in-charts) |
| `GET /v1/maintenance` | `maintenance.read` (every role) | whether the SBC is quiesced: `state` (`in-service`, `quiescing`, `drained`, `not-in-effect`), `code`, `since`, `calls`, `calls_up`, `checked_at`, `detail`. `calls` is how many calls are **left**: those that are up, those being set up (no answer yet, so in no count of the signalling service) and, for some seconds, those that ended. `calls_up` is how many of them are up, the number of the dashboard; it can be 0 while a call is being set up. Both are absent when not known. **A script that waits before a reboot waits for `state` = `drained`**, not for a number: only that also looks at the media; 404 on a host without maintenance (with a helper that cannot be asked, the state is still shown and quiesce and cancel answer 404); see [MAINTENANCE.md](MAINTENANCE.md) |
| `POST /v1/maintenance/quiesce` | `maintenance.manage` (admin) | refuses new calls, **emergency calls included**, with `code` (480, 486, 488, 500, 502, 503, 504; default 503; 422 otherwise); calls that are up go on; 409 `refused` on a node of a pair, 409 `busy` while another maintenance request is handled, 500 when the signalling service does not confirm (the quiesce is then not made); audited |
| `POST /v1/maintenance/force` | `maintenance.manage` (admin) | ends the calls that are left of a quiesce, **emergency calls included**; `confirm` must be `END ALL CALLS` (422 otherwise); 409 `refused` unless the SBC is quiesced; 500 `failed` when calls are still there at the end of the run (run it again) or cannot be listed; audited with the number of calls last counted |
| `GET /v1/calls` | `maintenance.read` | the calls that are up, oldest first: `{"listed_at":...,"calls":[{"call_id","to_trunk","answered_at","age_seconds"}]}` (the last three only for an answered call); made every 30 s; 503 `unavailable` when no current list is published |
| `POST /v1/calls/end` | `maintenance.manage` (admin) | ends the calls with one Call-ID, `{"call_id":"..."}` (1 to 1024 printable characters, 422 otherwise), or every ringing call from one address, `{"source":"192.0.2.10","confirm":"END RINGING CALLS"}` (one of the two, and `confirm` with `source`, 422 otherwise), **an emergency call included**: a BYE to both sides, or a CANCEL while it rings; no quiesce needed; 409 `refused` when there is no such call or this node is the standby of a pair; 500 `failed` when the call is still there after 60 s; audited with the Call-ID |
| `GET /v1/media/sessions` | `maintenance.read` | the sessions of the media relay without a dialog that the SBC does not release by itself, the oldest first: `{"listed_at","total","not_judged","sessions":[{"call_id","emergency","created_at","age_seconds","last_packet_at","quiet_seconds","last_signal_at","ports","seen"}],"confirmation","emergency_confirmation","warning"}`; 503 without a current list or listing of the calls ([MAINTENANCE.md](MAINTENANCE.md#releasing-a-media-session-without-a-call)) |
| `POST /v1/media/sessions/release` | `maintenance.manage` (admin) | releases one, `{"call_id":"...","confirm":"CUT THE AUDIO IF IN USE","seen":"..."}` (`seen` as the list gave it; the answer is `{"released","last_packet_at"}`, the last packet as the relay gave it just before the release) (for an emergency call `CUT THE 911 AUDIO IF IN USE`), which **cuts its audio if it is still in use**; 404 when it is not in the list, 409 when the SBC holds a call with that Call-ID (end it with `calls/end`) or the helper refuses (another session than `seen` says), 422 without the right phrase or a `seen`, 503 without a current listing; audited |
| `POST /v1/maintenance/cancel` | `maintenance.manage` (admin) | takes calls again; audited, and never held up by the write limit or by an audit log that cannot take records (so a full disk cannot keep the SBC refusing calls); 504 `timeout` when the helper does not answer, saying whether the request may still be carried out |
| `POST /v1/maintenance/peer/quiesce` | `maintenance.manage` (admin) | on the **active** node of a pair: makes the standby refuse new calls, **emergency calls included**, with `code` (as above; default 503; 422 otherwise). The service sends the command through the HA service over the authenticated link of the pair and the standby carries it out with its own helper and rules; 200 `{"action":"quiesce","code":503,"state":"done"}`; 409 `refused` when this node is not the active node, the other node is not heard on any path or is not seen as the standby, or the standby refuses (its reason is in the message); 409 `busy`; 503 `unavailable` when the standby does not answer (the command may still have been carried out) or the HA service cannot be reached; 404 `not_available` on a host that is not in a pair; audited |
| `POST /v1/maintenance/peer/cancel` | `maintenance.manage` (admin) | on the active node of a pair: makes the standby take calls again (the same route rules; only a standby that is not heard at all is not asked); audited, and never held up by the write limit or by an audit log that cannot take records |
| `POST /v1/ha/switchover` | `maintenance.manage` (admin) | makes the pair switch over, from either node. On the active node it hands the role to its standby; on the standby the node's HA service asks the active node (over the authenticated link of the pair) to hand the role to this node, and the active node checks the preconditions. The standby must be seen on both heartbeat paths, say it is ready, reach the gateway and have the media of every call that is up; when only the last is not so, the 409 names a phrase, and the request with `{"confirm":"3 CALLS LOSE THEIR AUDIO"}` goes on all the same (the body can be left out; 422 for anything that is not such a phrase; audited); 200 `{"state":"asked"}` (the hand-over follows within a few heartbeats: look at the status of the pair), 409 `refused` with the node's reason, 404 `not_available` on a host that is not a node of a pair, 503 `unavailable` when the HA service cannot be reached (also when the other node does not answer: the message then names the takeover); audited with the caller, the node's role and, on a standby, that it was forwarded. Poll `/v1/overview` (`ha.role`, `ha.switchover.state`) for the outcome. Calls up at that moment are not kept (calls are not replicated yet) |
| `POST /v1/ha/takeover` | `maintenance.manage` (admin) | on a **standby** that waits because the other node is silent: says that the other node is powered off, and makes this node the active one ([HA-REPLICATION.md](HA-REPLICATION.md#taking-over-by-hand)). **Two nodes are active if that is not true.** `confirm` must be `THE OTHER NODE IS POWERED OFF` (422 otherwise); 200 `{"state":"asked"}` (poll `/v1/overview`, `ha.role` and `ha.takeover`), 409 `refused` with the reason (the other node is heard, this node is active, quiesced, has just started or does not reach its gateway), 404 `not_available` on a host that is not a node of a pair, 503 `unavailable` when the HA service cannot be asked (then: `ha takeover` in the console of the node); audited, and never held up by the write limit or by an audit log that cannot take records |
| `GET /v1/recordings` | `recordings.read` (operator, admin) | the calls held by the recording client (`call_id`, `recording`, `servers`, `since`, `emergency`, and `unheard_codec`: the codec the call uses when no recording server took it, so that the recording may have no sound; `recording` is `false` for a call whose recording lost its audio and is being made again); 404 `not_available` without a `siprec` section; see [SIPREC.md](SIPREC.md) |
| `POST /v1/recordings` | `recordings.manage` (admin) | records an answered call by its Call-ID (`call_id`); a call that is already recorded is not recorded again; an emergency call goes on, unrecorded, when no server answers (`recording: false`, alarm `siprec.unrecorded`); 404 `no_call`, 409 `no_audio` (nothing to record: no audio since a takeover, or the media has ended), 502 `no_server`, 502 `no_media` (the media relay gave no copy), 429 `limit`, 429 `no_ports` (the media ports are kept for calls), 503 `unavailable`, 422 for a Call-ID that is not usable; audited |
| `DELETE /v1/recordings/{call_id}` | `recordings.manage` (admin) | ends the recording, and every copy the media relay still sends for the call (after a takeover also those of the other node); the call goes on; 404 `not_recorded`; audited |
| `GET /v1/cdrs` | `cdr.read` (viewer, operator, admin) | a page of call detail records, newest first, with filters (`from`, `to`, `number`, `match`, `direction`, `end_cause`, `trunk`, `emergency`, `result`, `call_id`) and a `cursor`; a viewer sees the numbers masked and cannot search by number (403); `unknown` in a record names the fields the SBC did not have (a takeover); 404 `not_available` when records are off; see [CDR.md](CDR.md) |
| `GET /v1/cdrs/{id}` | `cdr.read` | one record; 404 `not_found` |
| `GET /v1/cdrs/export` | `cdr.export` (operator, admin) | the records that match the filters as CSV (at most 10000 rows; cells that start with `=`, `+`, `-`, `@` are neutralised); audited with the row count and the names of the filters used; one export per 2 seconds (429) |
| `GET /v1/trace` | `trace.manage` (operator, admin) | the SIP trace of this node: filter, time, counters, calls; see [TRACE.md](TRACE.md); 404 `not_available`, 503 `unavailable` |
| `POST /v1/trace` | `trace.manage` | start one: `{"filter": "number" or "call_id" or "trunk", "value": "...", "minutes": 1 to 60}`; 409 `running`, 422 `invalid`; audited |
| `DELETE /v1/trace` | `trace.manage` | end it and forget what it kept; 204; audited |
| `GET /v1/trace/calls/{id}` | `trace.manage` | the messages of one call, without keys, location and other bodies; 404 `not_found`, 429 `rate_limited`; audited |
| `GET /v1/support/bundle` | `support.manage` (admin) | the support bundle of this node: its state, what a bundle holds, what is never in it, which node this is; see [SUPPORT-BUNDLE.md](SUPPORT-BUNDLE.md); 404 `not_available` |
| `POST /v1/support/bundle` | `support.manage` | make one: `{"from", "to", "call_id", "what", "when", "expected"}`, all optional (the last 2 hours; at most 7 days); 409 `busy`, 422 `invalid`; audited, and its end too (`support.made`, with the SHA-256) |
| `DELETE /v1/support/bundle` | `support.manage` | delete it; audited |
| `GET /v1/support/bundle/download` | `support.manage` | the file (`application/octet-stream`), at most 10 MB a second; 404 `not_found`; 409 `busy` while another download runs; 429 `rate_limited`, counted like changes; audited with the SHA-256, and refused when the audit record cannot be written |
| `GET /v1/alarms` | `status.read` | the active alarms (the most severe first) and the newest cleared ones (`?history=N`, 0 to 500, default 20); the status carries a count by severity (`alarms`); see [ALARMS.md](ALARMS.md) |
| `POST /v1/alarms/{seq}/ack` | `alarms.ack` (operator, admin) | says that the caller has seen an active alarm (204; 404 for one that is not active); audited |
| `GET /v1/mibs` | `status.read` | the SNMP MIB modules of the SBC: name, file name, title, the root the SBC uses (`enterprise`), and `registered` (false while that root is the documentation number, which no release has) |
| `GET /v1/mibs/{name}` | `status.read` | one module as text; `?channel=NAME` gives the alarm module for an SNMPv3 channel with an `enterprise` of its own (404 for a name that is no SNMPv3 channel, 422 when its `enterprise` is not below 1.3.6.1.4.1) |
| `GET /v1/audit?limit=`, `GET /v1/audit/verify` | `audit.read` | verify reads the whole log and is limited to one run every 5 s |
| `GET /v1/config`, `GET /v1/config/candidate`, `GET /v1/config/diff`, `GET /v1/config/impact`, `GET /v1/config/versions`, `GET /v1/config/export` | `config.read` | the running configuration, the candidate and its revision, the diff, the history, the configuration as an exchange document |
| `GET /v1/config/freeze` | `config.read` | whether an upgrade freezes the configuration, why, and until when that is lifted; see [UPGRADE.md](UPGRADE.md) |
| `POST /v1/config/freeze/lift` | `upgrade.manage` (admin) | lift it for an hour: `{"confirm": "CHANGE DURING UPGRADE"}`; 409 `not_frozen`, 422 `invalid`; audited. While frozen, a change answers 409 `frozen` |
| `PUT /v1/config/candidate`, `DELETE /v1/config/candidate`, `POST /v1/config/import` | `config.edit` | an import only loads the candidate |
| `POST /v1/config/commit`, `POST /v1/config/confirm`, `POST /v1/config/rollback` | `config.commit` | the answer of a commit and of a rollback has a `warning` when something is left to do, for example that the fence of a pair could not be checked; `confirm` answers 409 `console_change_waits` when the [console](CONSOLE.md) of the SBC is taking a change of its own back. A commit or rollback that changes the media relay's file (media addresses, relay port, adding or removing `ha`, `ha.link.peer`) or the addresses of a heartbeat path, or narrows where the media ports take audio from (`media_networks`), while calls are up on a node that is not the standby answers 409 `audio_at_risk`, naming a phrase; send it as `confirm_audio` to go on ([HA-REPLICATION.md](HA-REPLICATION.md#actions-that-would-cut-audio)) The phrase of `audio_at_risk` counts the sessions of the media relay without a call record that carry audio too, and is `CUT THE 911 AUDIO IF IN USE` when one is of an emergency call ([HA-REPLICATION.md](HA-REPLICATION.md#actions-that-would-cut-audio)). |

Every call that changes something is refused with 503 while the audit log cannot take a record (nothing is changed that cannot be
recorded), and answers 500 `audit_failed` if the record cannot be written after the change. **What is recorded, and what is bounded.** A successful login and every change that was carried out are always recorded. Refusals and
failures are recorded within budgets a minute, one per kind, each with a limit per source (or per actor) and a global one, so that one
caller cannot hide another's records behind its own flood: requests refused before authentication (a source outside the access list, an
invalid token) 10 per source and 40 in all; failed logins 10 per source and 40 in all; refusals and failures of authenticated callers 30 per
actor and 120 in all; audited reads that succeeded (listing users, tokens, the audit log) 60 per actor and 240 in all; exports of the configuration, which any role that reads the configuration may make, are recorded in a budget of their own (60 per actor and 240 in all a minute), so they cannot use up the one the listings above are recorded in. What is left out is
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
are open at once and 16 from one address (an IPv6 address by its /64), the listener on the management address of a pair included (one limit for both); only HTTP/1.1 is spoken (no multiplexed streams); and a request from outside the list is refused again at the HTTP layer.
`-allow` refuses a network wider than /8 (IPv4) or /32 (IPv6), and `-listen` must be an address of the host (never a wildcard, in any
spelling, nor a name). On a stop the service waits up to 30 s for the requests still running before it closes the stores.

## Running it

`osbc-api serve -listen ADDRESS:PORT -cert FILE -key FILE -allow NET[,NET...]` (HTTPS only, TLS 1.2 or newer, the key file mode 0600 or
0640 owned by the service; `-listen` names one address, never a wildcard; `-allow` is required, the management plane answers nobody by
default). State is under `/var/lib/osbc` (`auth/auth.json`, `audit/`), the audit key in `/var/lib/osbc/audit.key` (`osbc-audit keygen`). The configuration store is in `/var/lib/osbc/config` (`-config-dir`), and a commit is applied by the root helper `osbc-apply` through the spool `-apply-spool` (`/var/spool/osbc-apply`); `-root DIR` applies in the service's own process instead (development).
The first administrator and a reset for one who is locked out are made by the installer (or `setup`), and with `user reset NAME` in the [console](CONSOLE.md) of the SBC,
which stops the service for it (the stores belong to one process at a time). On a development host, with the service stopped and the password on standard input:

    printf '%s\n' "$PASSWORD" | osbc-api user create -name alice -role admin
    printf '%s\n' "$PASSWORD" | osbc-api user reset -name alice
    osbc-api user list

Each is an audit record (`cli.users.*`, by `host:<user>`), and the user must change the password at the first login.

## Slices

1. `internal/audit` and `osbc-audit`: the tamper-evident log and its verifier (done).
2. `internal/auth`: users, password hashing and policy, lockout, tokens, roles and permissions (done).
3. `internal/api`, `cmd/osbc-api`: the route table, OpenAPI generation, the HTTPS server, login, users, tokens, audit, status (done).
4. The configuration transactions (candidate, diff, commit with rollback, commit-confirm) as routes of the same table (done).
5. The CLI (`osbc-cli`) and the GUI are clients of this API; each is its own milestone.


## The pair in `GET /v1/overview`

`ha` of a node in a pair (every field is there unless noted; a value the node cannot say is `"unknown"`, never made up, and a status of the HA service that is old or cannot be read gives unknown values with the configuration's own values still in place; it never fails the overview):

```json
"ha": {
  "configured": true,
  "role": "active",
  "node_id": 1,
  "term": 7,
  "this_node": {"taking_calls": "yes", "quiesced": false},
  "peer": {
    "address": "172.16.0.2",
    "state": "online",
    "paths": [{"name": "link", "up": true, "last_heard_ms": 120}, {"name": "second", "up": true, "last_heard_ms": 480}],
    "role": "standby",
    "taking_calls": "yes",
    "quiesced": false
  },
  "vips": ["192.0.2.20/24"],
  "management_vip": "10.0.0.20/24",
  "holds_vips": true,
  "fence": {"configured": true, "method": "redfish"},
  "on_fence_failure": "hold",
  "switchover": {"state": "idle"},
  "media": {"state": "complete", "missing": 0, "emergency": 0},
  "last_change": {"time": "2026-12-20T10:00:00Z", "reason": "this node became active: the peer is silent and was fenced"}
}
```

- `role`: `active`, `standby`, `promoting` (fencing the peer before it takes over), or `unknown` (the status is old or cannot be read). `term` is 0 when unknown.
- `calls` (of the overview, not of `ha`) counts the calls of this node; on a standby they are copies of those of the active node, so do not add the two up. `drained` is there while an operator has quiesced the node: whether the last call has ended, decided as in `GET /v1/maintenance` (a call being set up, or media that still flow, is not drained even with `calls` 0).
- `this_node.taking_calls` is the overview's own `taking_calls`; `quiesced` is true when an operator quiesced this node (the signalling service refuses new calls, or the HA service says so).
- `peer.state`: `online` (both heartbeat paths are alive), `degraded` (one is), `offline` (none is), `unknown` (the status is not known). `paths` are the HA link (`link`) and the second path on the management network (`second`): `up` is a round trip proved within the dead time, `last_heard_ms` how long ago a heartbeat last arrived (absent when none has since the peer's process began). `unproven` is there, and true, while the two nodes have not heard each other on the addresses that this path has now: until they have, on both paths, this node neither powers the other off nor takes over by itself. `peer.role` is `active`, `standby` or `unknown` (a peer that is not heard, or is only taking over). `peer.quiesced` comes in the peer's heartbeat (authenticated with the pair's key); `peer.taking_calls` is `no` for a quiesced peer, `yes` for one that is heard and is not, and `unknown` when that is not known (a peer of an older version does not say; it is the quiesce state that is meant, not the state of its signalling service). `peer.quiesced` is false when `taking_calls` is `unknown`.
- `holds_vips` is true when this node is the active node (the node holds the service addresses and the management address then); false when it is not or that is not known. `management_vip` is absent when the pair has none.
- `switchover.state`: `idle` (also when not known), `in_progress` (asked: the standby has not taken over yet; at most 30 s) or `failed` (the request ended with no hand-over; said for ten minutes), with `since`.
- `media` is whether the standby has the media of every call that is up: `complete`, `incomplete` (`missing` calls would have no audio after a takeover, `emergency` of them are emergency calls or may be), or `not_compared` (nothing is known: the standby is away or has just started, or its release does not compare). Absent while the role is not settled ([HA-REPLICATION.md](HA-REPLICATION.md#every-session-on-both-nodes)).
- `takeover` is there only on a node that needs a person: `state` is `offered` (the other node is silent and this node does not take over by itself), `in_progress` (asked, with `since`) or `failed` (it ended without the role, with `since` and `reason`; said for ten minutes).
- `accounts` is there when the pair replaces, or replaced, the users this node had of its own: `{"state": "pending", ...}` on a standby that has not taken the active node's yet, `{"state": "taken", "time": ..., "set_aside": 1, "replaced": 1}` afterwards (users only this node had, and users of the same name that are the active node's now), with `kept` true when those set aside are in `auth.json.dropped` on that node. Never a name; see [HA-REPLICATION.md](HA-REPLICATION.md).
- `last_change` is the last change of role this node made since its HA service started; absent when there was none (a node that has not changed role has nothing to say).
