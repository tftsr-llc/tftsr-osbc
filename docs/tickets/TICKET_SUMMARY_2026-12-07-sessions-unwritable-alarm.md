# Ticket summary: alarm for a peer session database that cannot be written (M4.6c6)

## Description
The media relay of a node writes its sessions to the session database of its peer. If that database cannot be reached, refuses the pair's password or refuses writes, a failover loses the media of calls made since, and nothing said so.

## Acceptance Criteria
- A new major alarm `ha.sessions.unwritable` names the node, the peer and the reason.
- It is raised after three failed probes in a row, and cleared at the first success.
- It is raised only while the peer is heard (a lost peer has its own alarm).
- The password never appears in the alarm, the log or an error; the answer of the database is cut to one printable line.
- The probe stops with the service, and a stop does not count as a failure.

## Work Implemented
- `internal/ha/sessprobe.go`: `SessionProbe` (AUTH then SET with an expiry, limited reply, timeout), `keepSessions` loop.
- `internal/ha/node.go`: `SetSessionsWritable`, the condition in `sync`; `service.go` runs the loop and waits for it at stop; `assemble.go` wires it with the derived password.
- Catalogue `internal/alarm/alarm.go` and `docs/ALARMS.md`; `docs/HA-REPLICATION.md`; `docs/ROADMAP.md`.

## Testing Needed
- Unit tests (fake database: right and wrong password, refused write, gone, silent, junk, long reply, cancel, three-in-a-row loop, alarm raise and clear).
- `make integration`; Gitea CI.
- Live on the lab pair: stop valkey on one node, see the alarm on the other after about 45 s and its clearing after the restart.
