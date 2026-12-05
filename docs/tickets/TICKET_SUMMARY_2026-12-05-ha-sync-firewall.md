# Ticket summary: the firewall rule for the pair's replication port (M4.5b3)

## Description
The replication of the configuration travels over TCP port 7912 on the HA link. The firewall of a node in a pair must let the peer open that connection, on the HA link only, and nothing more.

## Acceptance Criteria
- The HA link's chain accepts new TCP connections to port 7912 from the peer's address on the HA path to this node's address on it, and no other source.
- The management link, the service links and the input chain have no rule for the port; no pair means no rule.
- The heartbeat rule stays the last before the final drop; IPv4 and IPv6 paths are both handled; an address that is not the link's own, a mixed family or text in an address gives no rule.

## Work Implemented
- `render.syncRule` and its use in the HA role's chain; `docs/NETWORK.md`, `docs/HA-REPLICATION.md`, ROADMAP (M4.5 done).

## Testing Needed
- Unit tests and mutation checks (done); `make integration` loads the ruleset into nft; the live two-node run (M4.7) shows the standby taking an offer through the link.
