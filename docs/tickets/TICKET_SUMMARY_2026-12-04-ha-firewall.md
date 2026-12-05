# The firewall lets the pair's heartbeats in (M4)

## Description
The firewall rules of the HA link allowed only ping and neighbour discovery "until the peer's address is configured". With the `ha` section the rules now let the peer's heartbeats in on the two paths, and nothing else from the peer.

## Acceptance Criteria
- With an `ha` section: on the HA link, `ip saddr <peer> ip daddr <local> udp dport 7911 accept` for the link path (IPv6: `ip6`); on the management link the same for the second path; only when the path's local address is one of that link's own addresses, and only from the peer's address.
- Nothing on the service link; no rule at all without an `ha` section; the management API rules and the final drop are as they were.
- The port is one constant (`config.HAHeartbeatPort`) for the firewall and the service.

## Work Implemented
`heartbeatRule` and its use in `linkRules` (`internal/render/firewall.go`), `config.HAHeartbeatPort`, `docs/NETWORK.md`. Tests first (IPv4, IPv6, wrong-link, no pair).

## Testing Needed
Security review. The live failover test shows the heartbeats crossing the real firewall. Note: a configuration with an `ha` section needs the license feature `ha` to render (as before).

## Security review (round 1)
Found and fixed: the weak-host guard of the service link (`fib daddr type local ... != { own addresses } drop`, before the established rule) did not know the virtual addresses, so on the active node every packet to a virtual address would have been dropped; the virtual addresses are now the own addresses of the service link whose network holds them (and of no other link). The heartbeat rule also names the source port (`udp sport 7911`), as the transport refuses any other. Tests: the guard with and without a pair, on the right link only, before the established rule; the rule last before the drop; `heartbeatRule` on addresses that cannot be right.
Open and noted: (1) the signalling and the media still use the node's own addresses (a listen address must be an address of a service link, and the SIP and media rules are keyed on them): the signalling on the virtual addresses is the next slice of the work on state and failover; (2) a rate limit on the heartbeat port would have to sit before the established rule (heartbeats are the same flow in both directions) and only bounds CPU, since a spoofer shares the peer's bucket: not done; (3) the nft syntax of the new rule is checked in the live test of the full failover.
