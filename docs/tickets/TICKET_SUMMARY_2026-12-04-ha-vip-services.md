# Signalling and media on the virtual addresses (M4)

## Description
The peers reach the pair on the virtual addresses, so the signalling and the media relay must be able to use them. Until now a listen or media address had to be an address of a service link, and the firewall, the host's sysctls and the routing knew only those.

## Acceptance Criteria
- A virtual address of the `ha` section is accepted as a `listen` address (on a link that carries signalling) and as a media address (on a link that carries media), on the service link whose network holds it, with its prefix length; an address that is not a virtual one is refused as before; without a pair there are none.
- The firewall chain of that link lets the SIP ports and the media range in on it; no other link does.
- The host may bind an address it does not hold yet (`net.ipv4.ip_nonlocal_bind` and `net.ipv6.ip_nonlocal_bind`), so that both nodes can start the services.
- What is sent from a virtual address goes by the table of its link (a routing rule in the link's keyfile), for links that have their own table; a change of the virtual addresses is a change of the host's network.

## Work Implemented
`Config.virtualAddressesOf`, `VirtualAddresses`, `NetworkLinks` (the model's links with the virtual addresses worked out; the field in `Interface` is not exported and not part of any document), `ServiceAddresses` with them; `linkRules` and the guard; `sysctl-osbc.conf`; `hostnet` keyfile rules; `cfgstore` uses `NetworkLinks` for the digest of the network, the change test and the apply. Tests first for each.

## Testing Needed
Security review; the live test of two nodes (a call to the virtual address reaches the active node, after a failover the other). Open: which address the signalling puts in `Via` and `Contact`, and the relay advertises, on a node with both addresses.

## Security review (round 1)
Fixed: with several service links the SIP address, its media address and the trunk's route were matched on the real addresses only, so a virtual address was never attached to its link (`MediaAddressFor`, `validateMediaLinks`, `trunkReachableFrom` now use the link's addresses with its virtual ones; a test with two service links, each with a virtual listen and media address); a change of the virtual addresses that renders nothing in the host's network (the default route's link, a link with no gateway) is no longer a change of the network (`sameInterfaces` also compares the rendered files); the table of CONFIG.md.
Noted, not done: `ip_nonlocal_bind` is set on every node (the comment says so; a narrower option is `ip_free_bind` for the signalling and a drop-in written only with an `ha` section). On the standby, the signalling bound to a virtual address that is not there sends nothing over IPv4 (the kernel refuses the source), but IPv6 may send from it: verify in the live test of two nodes, with the dispatcher's probes. On upgrade, a first HA commit needs one confirmed network commit before the rule is on disk (the recorded render has no virtual-address rules).
