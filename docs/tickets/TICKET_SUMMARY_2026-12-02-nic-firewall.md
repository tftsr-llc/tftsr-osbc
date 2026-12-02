# Network interface roles, slice 2: the firewall per role

## Description

Slice 2 of the network interface roles ([NETWORK.md](../NETWORK.md)). The SBC renders an nftables ruleset from `interfaces[]`: each link with a role has its own
chain, selected by the interface a packet comes in on, and everything else is dropped. The management link accepts the API and SSH only from the sources named in
the model; a service link accepts the SIP ports and the relay's port range on the addresses that carry them; the HA link accepts nothing but ping and neighbour
discovery until its peer is configured (slice 5). The rules are installed with the configuration, loaded by the root helper with a way back, and loaded again at boot.

## Acceptance Criteria

- A configuration without `interfaces` renders no firewall file, loads nothing and leaves the host's firewall alone; one that had interfaces and no longer does has our table removed.
- The management link needs `allowed_sources` (no host names, nothing wider than /8 or /32, no host bits, no duplicates, at most 64): a management link nobody may reach is refused.
- Rules are keyed on the ingress interface; a packet from an interface with no role is dropped; nothing is forwarded; a packet for the management address that arrives on a service link is dropped.
- Service links open only the ports of what they carry, each on the address that carries it.
- The file replaces our table in one transaction (`table; delete table; table {…}`) and touches no other table.
- The host is checked first (each link exists with its addresses). The unit checks the rules, then loads them; a refusal, a failed load or a failed service restart puts the previous files and the previous rules back. A change of the rules alone restarts nothing; an apply that changes nothing loads them again.
- The rules are loaded at boot before the network comes up by `osbc-firewall.service`, which owns them; the helper holds no capability and writes `/etc/osbc-firewall` (root only).
- A scan of each link of a multi-link container network from outside finds only that role's ports.

## Work Implemented

- `internal/config/interfaces.go`: `allowed_sources`, `https_port` (8443), `ssh_port` (22) on the management link with their validation; `Config.Management()`.
- `internal/render/firewall.go`: `Firewall(config)`, rendered from parsed values; added to the file set as `osbc.nft`. `MediaPortMin/Max` kept equal to the relay's template by a test.
- `internal/deploy`: the `osbc.nft` target (optional) at `/etc/osbc-firewall/osbc.nft`.
- `internal/cfgstore/system.go`: `FirewallHostCheck`, `FirewallLoad`, `FirewallUnload` (fixed argument lists asking systemd, no shell); host check first, load before the restarts, rollback with the files, no restart for a rules-only change.
- Packaging: `osbc-firewall.service` (checks, loads at boot and on reload, removes the table on stop), the `/etc/osbc-firewall` directory for the helper, the `nftables` package.
- Security review: 14 findings, fixed or documented (host check, family check of the sources, no restart for a rules-only change, reload on an unchanged apply, rollback only from restored files, no capability for the helper, an own directory, MLD, router advertisements, forwarding; the lockout is covered by commit with `confirm_seconds`).
- `test/netprobe`: the listener and scanner of the live test.
- Docs: NETWORK.md (slice 2), CONFIG.md, README.md, ROADMAP.md; the golden export document regenerated (the version 1 pre-release exception: `interfaces` was never in a release).

## Testing Needed

- `go test ./...`, `make lint`.
- `make integration`: `TestEachLinkOfAMultiLinkHostShowsOnlyItsRolesPorts` (control scan without rules, scan with rules from the allowed and a not allowed source, the management address reached through the service link, the HA link, an outbound connection, ping, the table removed again) and `TestLoadingTheRulesAgainReplacesTheTable` (one table after two loads; a host table stays).
- On a real host with several NICs, after slice 3: a configuration whose `allowed_sources` leaves out the operator is reverted by commit-confirm.
