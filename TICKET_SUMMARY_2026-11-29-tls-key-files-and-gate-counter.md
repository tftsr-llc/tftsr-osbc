# OSBC: TLS key-file check at install; refused-by-gate calls are counted

## Description

Two small hardening items from the TLS name-check review. (1) Nothing checked that a TLS private key placed in `/etc/osbc/tls` was
safe: a key readable by others, a symlink, owned by someone else, or in a directory others can write was installed without a word.
(2) A call the TLS trunk gate refused (no verified certificate naming the trunk) left only a log line; an emergency call refused
that way was not counted at all.

## Acceptance Criteria

- `osbc-render` refuses to install, before writing anything, when a private key named by a TLS context is missing, a symlink, not a
  regular file, owned by another user, accessible to others, writable by its group, or group-readable by a group other than root's,
  the installer's or `kamailio`; and when a directory on the way is a symlink, owned by another user or writable by group or
  others. A dry run does not look.
- Every call the gate refuses increments `tls_gate_refused` in the `stats` table; one that carried an emergency marker also
  increments `tls_gate_refused_emergency`.

## Work Implemented

- `internal/deploy/keys.go` (`CheckKeyFiles`), called by `cmd/osbc-render` before `deploy.Install`; unit tests and an end-to-end
  test (refused with 0644, accepted with 0640, dry run unaffected).
- `internal/render/tls_probe.go` (gate counters), `kamailio.go` (the `stats` table and `route[STAT_INC]` now exist with TLS trunks
  too); unit and live tests (the refusal is read back with `kamcmd htable.get stats tls_gate_refused`).
- Security reviews: three key-check findings fixed (ancestor directories, the key's group, owner check when the owner cannot be
  read); the counter review found nothing.
- Docs: `docs/CONFIG.md`, `docs/EMERGENCY.md`, `docs/ROADMAP.md`.

## Testing Needed

- `make test lint` and `go test -count=1 -timeout 90m -tags integration ./...` (about 27 minutes).
- On the real image: install with a key at 0640 root:kamailio in `/etc/osbc/tls` (0750 root:kamailio) passes; chmod 0644 stops the
  install with a message naming the key.
- Not covered: the certificate and CA files, a key replaced after the check, a key reload through the API (none yet).
