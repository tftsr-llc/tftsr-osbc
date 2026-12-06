# M4.6c2: the unit of the relay's session database

## Description
The session database of a pair (Valkey, M4.6c1) needs a unit that exists on a pair only and is confined like the other services.

## Acceptance Criteria
- The unit does not start without the HA runtime file, and is not enabled in the image.
- The applier enables it with the HA service, disables it with it, and restarts it only when this node's address on the HA link changes.
- It has no capability, a read-only file system and the other limits of the services; it starts and answers under them.

## Work Implemented
- `packaging/sbc/valkey-osbc.conf` (drop-in), `packaging/sbc/Containerfile`, `internal/cfgstore/ha_apply.go` (`dbUnit`, the `database-restart` action, `linkAddressChanged`), tests in `internal/cfgstore/ha_apply_test.go` and `cmd/osbc-render/valkey_unit_test.go`, docs.
- Live check in a systemd container: inactive without the file, active with it, answers, exposure 1.7.

- From the security review: the database's enable, disable and restart are separate actions whose failures are only logged; `/etc/valkey` is the installer's (Containerfile, a replacement of the package's tmpfiles line, `-/etc/valkey` in the applier's writable paths); no start limit; no options file; `ProtectProc`, `ProcSubset`, `RemoveIPC`.

## Testing Needed
- Unit tests (done), `make integration`, CI.
- Next: the firewall rule for TCP 6379 from the peer, the alarm for a database that cannot be written, the password; then M4.7. The database is still unauthenticated on the HA link until those land.
