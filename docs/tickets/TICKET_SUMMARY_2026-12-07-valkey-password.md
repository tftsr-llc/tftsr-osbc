# A password for the session database of a pair

## Description
The per-node Valkey database that carries the media relay's sessions to the other node (M4.6c) had no password: anyone who could connect (the peer's address on the HA link, or any local process on the loopback) could write sessions that the other node's relay would load after a failover, or delete the copy. The firewall narrowed who could connect; it did not say who may write.

## Acceptance Criteria
- The database refuses every client that does not give the pair's password.
- The password is the same on both nodes without a second secret to pair, and is not the pair key nor a key in use elsewhere.
- The pair key stays with the one program that reads it.
- A pair cannot be rendered without a good password; nothing world readable holds it.
- The relay and the two helpers that read its ports keep working; a call survives a failover with the sessions going over the authenticated database.

## Work Implemented
- `internal/ha/sessionpw.go`: `SessionPassword` (HMAC of the pair key with a label).
- `cmd/osbc-ha`: `session-password` prints it, or with `-out` writes it (mode 0640).
- `packaging/sbc/osbc-ha-password.service`: a hardened one-shot unit of the user `osbc-ha` that writes the password to `/run/osbc-ha-password/password` (the key's user and group); `osbc-apply.service` (no capability) joins the groups `osbc-ha` and `ngcp-rtpengine` to read it and to give the relay's file to its group.
- `cmd/osbc-apply`: starts the unit, reads the file (regular, no link, size limit) and gives it to the renderer as `Runtime.SessionPassword`.
- `packaging/rtpengine/rtpengine.spec`: the relay's file ships 0640 root:ngcp-rtpengine.
- `internal/render`: `ErrSessionPassword` (a pair needs 64 lower case hex characters); the password in `rtpengine.conf` for both database lines; only its SHA-256 in `valkey.conf`.
- `internal/deploy`: `rtpengine.conf` is mode 0640 with group `ngcp-rtpengine` (replaced when the mode is wrong, restored the same way, refused when the group cannot be set).
- `osbc-sigstatus.service`, `osbc-reaper.service`: the relay's group, to read the ports.
- `docs/HA-REPLICATION.md`, `docs/CONFIG.md`, `docs/ROADMAP.md`.

## Testing Needed
- Unit: `go test ./...`, `make lint`, `make integration`.
- Live (done on the lab pair, 2026-12-07): the unit on both nodes, a process with no capability and the group reads the file, one without it is refused, the journal never holds the password; `NOAUTH` without a password, `WRONGPASS` with a wrong one, `PONG` with the derived one, the same derived value on both nodes, ten calls survive a power-off of the active node.
- On a real upgrade: apply on both nodes in one maintenance window (the relay restarts).
