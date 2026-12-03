# Network interface roles, slice 4c: a routing table for each link

## Description

The host has one default route, so what the SBC sent from the address of a second service link left by the default link. Each link that is not the default route and has a gateway now has a routing table and rules of its own in its NetworkManager keyfile. A trunk's source is also trusted on its own link's address only, for a first INVITE too.

## Acceptance Criteria

- A link with a role and a gateway that is not the default route has a table (100, 101, ...), its default route through its gateway in that table, and a rule `from <address>` for every address of the link at priority 100; the connected route stays in the main table; the default-route link, the HA link and links with no gateway have none.
- A trunk behind the gateway of its link is accepted; behind a link with no gateway of its family and not the default route, refused.
- A trunk's sources (and the emergency sources that are trunks') count on the address of the trunk's local address only; the allowed sources are global.
- The revert takes the rules away.

## Work Implemented

- `internal/hostnet/keyfile.go`: `routingTables`, `routeN`/`routeN_options` and `routing-rule` in the IPv4 and IPv6 sections.
- `internal/config`: the trunk reachability rule relaxed to the link's gateway.
- `internal/render/kamailio.go`: the trusted and emergency source tables keyed on source and receive address with several listeners.
- Docs: NETWORK.md, CONFIG.md.

## Security review

Ten findings, fixed or documented: the table holds the link's own networks too (a default route alone sent even on-link traffic through the gateway), table numbers come from the link name, the rule priority is 10000, a change of the rendering needs a time to confirm (the store keeps a digest), packets for another link's address are dropped before the established rule, a trunk with a host name needs sources, the default route counts per family, the revert leaves the tables empty (live test). Documented: the IPv6 text of the bound keys, a carrier that sends to another listener than its local address is refused.

## Testing Needed

- `go test -race ./...`, `make lint`.
- `make integration`: `TestALinkThatIsNotTheDefaultRouteRoutesByItsOwnTable` (a real NetworkManager: rules, tables, `ip route get` per source address, one default route, the revert) and `TestATrunkSourceIsTrustedOnItsOwnListenerOnly`.
- On a host with two service links: a call to a carrier on each, and the packets seen on the right link.
