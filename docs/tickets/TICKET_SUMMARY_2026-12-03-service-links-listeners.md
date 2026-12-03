# Network interface roles, slice 4a: several listen addresses and a sending address per trunk

## Description

The renderer, the validator and the egress checker assumed one listener address and one address family. `listen.addresses` adds SIP listeners and `trunks[].local_address` names the address a trunk is called from, so trunks on different service links and in different address families work on one SBC.

## Acceptance Criteria

- Every listen address (at most 8) gets a listener for each transport that has a port; with `interfaces`, each is an address of a service link that carries signaling.
- A trunk's family is that of its local address (host, sources and alternates); an allowed source needs a listener of its family; an alternate that is any listener of the SBC is refused.
- The trunk's messages leave by the socket of its local address and the caller's by the one its INVITE came in on, for the whole dialog, including the failover retry; a configuration with one listen address renders exactly as before.
- The firewall opens the SIP ports on every listen address of a link; every TLS listener has its server profile.

## Work Implemented

- `internal/config`: `Listen.Addresses`, `Listen.All`, `Trunk.LocalAddress`, `Trunk.Local`, the family and self-loop checks per trunk and listener, the signaling-link check for every listen address.
- `internal/render`: the listeners, `$var(tsock)` per trunk, `$dlg_var(tsock)` and `$dlg_var(csock)` and `set_send_socket` in the relay route and the failover retry, the TLS profiles, the firewall rules.
- `test/siprobe`: `via-N` scenarios (which address of the SBC the trunk saw the INVITE from).
- Docs: CONFIG.md, NETWORK.md.

## Security review

Fourteen findings, fixed or documented: a trunk is believed only on the address of its own link (and the caller's in-dialog requests only where its INVITE came in); the probes leave from the trunk's local address; the relay writes its address in the family of the side the SDP goes to; a send socket that is not a listener refuses the message; the retransmitted 2xx leaves by the caller's socket; `$var(tsock)` is reset; a trunk is not the SBC's own listener; a trunk is on its link's network or the link has the default route (until per-link routing); with both families a trunk is an IP address and media addresses cover both. Documented: the trust of a first INVITE is by source address (per-link reverse-path filtering comes with source routing), double Record-Route, one TLS profile on every address, workers per listener.

## Testing Needed

- `go test -race ./...`, `make lint`.
- `make integration`: `TestEachTrunkIsCalledFromTheAddressItNames`, `TestACallThroughATrunkOfTheSecondAddressCompletes`, `TestAConfigurationWithSeveralListenAddressesPassesKamailiosCheck`.
- On a host with two service links: a call through a trunk on each, and the BYE of each from the right address.
- Still to build in slice 4: media realms and per-link source routing.
