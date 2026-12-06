# Ticket summary: firewall rule for the relay's session database (M4.6c3)

## Description
The session database of each node of a pair is written by the peer's relay over the HA link. Nothing let that connection in yet.

## Acceptance Criteria
- TCP 6379 is let in on the HA link only, from the peer's address on the path to this node's address on it, for new connections only, in both address families.
- No other link has the port open; a host without a pair has no rule; the heartbeat rule stays the last before the drop.
- A path that cannot be right (address not the link's, mixed families, text, zone) gives no rule.
- The port in the firewall is the port the database listens on.

## Work Implemented
- `internal/render/firewall.go`: `sessionRule` (shares `peerTCPRule` with `syncRule`), placed after the call replication rule.
- Tests in `internal/render/firewall_test.go`; docs (HA-REPLICATION.md, ROADMAP.md) updated, including a stale line on `ip_nonlocal_bind`.

## Testing Needed
- Unit tests; `make integration` (the firewall is loaded with real nft in a container).
- Open: alarm for an unwritable peer database, the password, live two-node test (M4.7).
