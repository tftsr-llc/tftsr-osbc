# Proxy sets and one trusted-address model (parts 1 and 2 of 4)

## Description
Named lists of addresses (IP, CIDR or host name, with optional source ports and protocols) that trunks refer to, and one list of a trunk's trusted
addresses that the configuration checks and the signalling script read.

## Acceptance Criteria
- A trunk takes SIP from the elements of its proxy sets, on their transports, and on their source ports for UDP.
- A configuration without proxy sets renders the same files as before, and stored documents still load.
- Host names are looked up by `osbc-dns` with the 24 hour trust through a DNS outage.

## Work Implemented
- `proxy_sets`, `trunks[].proxy_sets`: model, validation, schema help, export and import, pair replication, web editor, CLI (by the generic paths).
- SIP trust, emergency sources, MSRP allow list, parallel-fork sources, DNS alarm, console peer list.
- Members that carry media are added to a trunk's `media_networks`, host names excepted (warning `media_proxy_name`).
- Transfers (REFER, the transfer call), call records, the SIP trace and i3 logging know a trunk by its members too (`trunkTests`).
- Warning `proxy_name_rules` where rules or `emergency_by_rules` name a trunk with a host-name element.
- Not built: closed media firewall, the statement before a commit, the drop alarm, destinations.

## Testing Needed
- `make integration`, not run: it includes `internal/render/trust_integration_test.go` (the script of proxy sets through `kamailio -c`, and a host-name
  element on its ports), which has never been run.
- A live pair: proxy sets replicate to the standby.
- A security review by a second reviewer.

## Security review
A second reviewer found five faults, all fixed with a test each: a host-name media element opened the media ports to every address; the transfer veto,
transfers from members, call records, trace and i3 logging did not know members; and nothing said that rules pass by host-name members.

A re-review found two more in the noting of expected transfer calls, also fixed with tests: the address of a caller at a network or name member did not
lead to the token, and a caller of two sides filed it under one only.

Holds by design: a host name never says which trunk a call is from (no routing, emergency or media choice hangs on a DNS answer), port limits never apply
to TCP or TLS source ports, and a set adds trust and never removes any.
