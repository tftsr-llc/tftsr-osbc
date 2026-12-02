# Network interfaces and their roles

The SBC separates its networks by link. Each link has one **role**, and each service uses only the addresses of the links that may carry it, so signaling
and media cannot end up on the management network, or on the link between the two nodes of an HA pair, by a typing mistake.

| Role | How many | What it carries |
|---|---|---|
| `management` | exactly one | the GUI, the REST API, the CLI over SSH, and what the operator configures for NTP, DNS, syslog and the license server. **No SIP and no media.** Internal network only. |
| `service` | one or more (typically 1 to 4) | SIP signaling and media (RTP/SRTP), and the other SBC tasks (NENA i3 services, SIPREC, MSRP). A service link says what it may carry: `signaling`, `media`, or both (the default). |
| `ha` | at most one (exactly one when HA is on, which is not built yet) | the heartbeat and the replication of configuration, registrations and dialogs between the two nodes, on an isolated network that carries nothing else. It has no floating address. |

A link is an **ethernet** NIC, a **vlan** on a link, or a **bond** of ethernet NICs, at the operator's choice, for any role. The NICs of a bond and the parent of a
VLAN carry other links and have no role and no address of their own.

This page is the design of the whole item and says which part is built.

| Slice | What | State |
|---|---|---|
| 1 | The model (`interfaces[]` in the configuration) with its validation, and the check that the addresses of the services are on the links that may carry them. | built |
| 2 | `nftables` rendered per role, and a live test that scans each link from outside and finds only its role's ports. | open |
| 3 | The host's network configured from the model (bonds, VLANs, addresses, gateways, MTU) through NetworkManager, applied with commit-confirm so a mistake reverts. | open |
| 4 | Several service links in the signaling: a listener on each, a link chosen per trunk, media realms per link (the per-link source routing). | open |
| 5 | The HA link in the keepalived and replication work (M4). | open |

## The configuration (slice 1)

`interfaces` is a list at the top of the configuration, next to `listen` and `rtpengine`. **Without it nothing changes**: `listen.address` and
`rtpengine.media_addresses` are used as they are and no role is checked. With it, the rules below hold. It is a host-bound section of an export (an import
leaves it alone unless asked, see [CONFIG.md](CONFIG.md)).

```json
"interfaces": [
  {"name": "eno1", "kind": "ethernet", "mac": "ac:1f:6b:00:00:01"},
  {"name": "eno2", "kind": "ethernet"},
  {"name": "bond0", "kind": "bond", "members": ["eno1", "eno2"], "bond_mode": "802.3ad",
   "role": "management", "addresses": ["10.0.0.5/24"], "gateway": "10.0.0.1"},
  {"name": "eno3", "kind": "ethernet"},
  {"name": "eno3.100", "kind": "vlan", "parent": "eno3", "vlan_id": 100,
   "role": "service", "carries": ["signaling", "media"],
   "addresses": ["192.0.2.10/24", "192.0.2.11/24", "2001:db8::11/64"], "gateway": "192.0.2.1", "mtu": 1500},
  {"name": "eno4", "kind": "ethernet", "role": "ha", "addresses": ["172.16.0.1/30"]}
]
```

| Field | Meaning |
|---|---|
| `name` | The kernel's name of the device, at most 15 characters (`[a-z][a-z0-9_.-]`). An ethernet link is named as the system names it; a VLAN or a bond is made with this name. |
| `kind` | `ethernet`, `vlan` or `bond`. |
| `mac` | Ethernet only: pins the link to the NIC with this hardware address, so it stays the same link when the kernel names the NICs in another order. Lower case, `02:00:00:00:00:01`. |
| `parent`, `vlan_id` | A VLAN: the link it runs on (an ethernet link or a bond, not another VLAN) and its tag, 1 to 4094. |
| `members`, `bond_mode` | A bond: its ethernet links (each in at most one bond) and `active-backup` (the default) or `802.3ad`. |
| `role` | `management`, `service` or `ha`. Empty for a link that only carries others. |
| `carries` | A service link only: `signaling`, `media`, or both (the default). |
| `addresses` | The link's addresses with their prefix length, IPv4 or IPv6, at most 8: `192.0.2.10/24`. |
| `gateway`, `gateway6` | The IPv4 and IPv6 next hops of the link (a dual-stack link has both): a route for this link's own traffic. On one of the link's networks (`gateway6` may be a link-local address, where an IPv6 router is normally reached), not the network's own or broadcast address, and needs an address of its family on the link. None on the HA link. |
| `default_route` | The link whose gateways are the host's default routes. At most one link for each address family (IPv4, IPv6). |
| `mtu` | 576 to 9216; at least 1280 with an IPv6 address; a VLAN's is at most its parent's (default 1500); a bond's members take the bond's. |

The rules (a layout that breaks one is refused with the name of the link):

- Exactly one `management` link, at least one `service` link, at most one `ha` link. At most 16 links.
- A link with an address has a role, and a link with a role has an address. The NICs of a bond and the parent of a VLAN have neither. (An address on the untagged
  side of a link that also has VLANs is a legitimate layout elsewhere; here the untagged side is not used, so that no traffic can arrive on it unseen.)
- An address is a specific unicast address with its prefix length (at least /8 for IPv4 and /48 for IPv6: a link does not claim the whole address space), not the network's own or (IPv4) broadcast address, not loopback, link-local, multicast or
  unspecified, not in 0.0.0.0/8 or 240.0.0.0/4, and is on one link only. The networks of two different links must not overlap (two links in one network are a routing ambiguity).
- A gateway is a router on one of the link's networks (or an IPv6 link-local address) and is not one of the SBC's addresses. Names the kernel uses (`lo`, `all`,
  `default`, `bonding_masters`) are not link names; a MAC address is a NIC's unicast address.
- `carries` only on a service link. The management and HA links carry no SIP and no media, by construction.
- **`listen.address` must be an address of a service link that carries signaling, and every `rtpengine.media_addresses` entry an address of a service link that
  carries media.** (Today there is one `listen.address`; several signaling links come with slice 4.)

## Slice 2: the firewall

`nftables` is rendered from the same model: each link allows only its role's ports, in its own chain, with the rest dropped. **Rules are keyed on the ingress
interface, not on the link's network** (an operator reaches the management link through its gateway from other subnets). Management: the API and SSH ports, from the
addresses of an explicit `allowed_sources` list for the management plane (the API already has one). Service: the configured SIP ports and the RTP range on the addresses
that carry them. HA: the peer's address only, for the heartbeat and replication. ICMP and IPv6 neighbour and router discovery are allowed on every link, from link-local
sources too (an IPv6 gateway is normally a link-local address). It is installed through the same configuration commit as everything else, and a live test scans each
link of a multi-link container network from outside and finds only that role's ports.

## Slice 3: the host's network

**Decided: NetworkManager** (the default on Rocky Linux 9). The SBC writes a keyfile for each link, `osbc-<name>.nmconnection`, mode 0600, and applies it with
`nmcli connection reload` and `nmcli connection up`. Written down from the security reviews of the model:

- **What the keyfiles say is pinned, not left to NetworkManager's defaults.** Addresses are `manual` (no DHCP, no `auto`), `ignore-auto-routes` and `ignore-auto-dns`
  are on, IPv6 is `manual` when the link has an IPv6 address and `disabled` when it has none (so a router advertisement cannot give a service or HA link an address or a
  default route), and **every link has `never-default=yes` except the one that `default_route` names** (NetworkManager makes any connection with a gateway a
  default-route candidate otherwise).
- **Ownership is by record, not by name.** The root helper keeps a record of the connections it made (their UUIDs) and changes or removes only those; it is written
  with fsync and an atomic rename, mode 0600, root only. A connection an administrator named `osbc-x` is never taken for the SBC's, and **a lost or damaged record is
  never rebuilt by matching names**: the helper refuses to apply until the operator adopts the connections explicitly. The installer's own profile of a NIC (it
  competes with ours on the same device) is set to autoconnect off, not deleted, when the SBC takes the device over.
  - An **empty or absent `interfaces` means "leave the host alone"**: nothing is changed or removed, the SBC's connections stay as they are.
  - A link taken out of a model that still has others: the SBC's connection for it is removed and the installer's profile of its device gets autoconnect back.
  - A link added later under a name the host already has as a device the SBC does not own is refused.
- **The root helper trusts nothing from the API process.** It validates the model again with the same validator, renders every keyfile and rule from parsed values
  (`netip.Prefix.String()`, names that matched the pattern), never from raw strings, and checks the host: each ethernet link exists, is a physical NIC (not `lo`, a
  bridge, a veth or a tunnel), and matches its MAC; a VLAN or bond name is not already a device the SBC does not own; a bond's members are free; no address collides
  with another the host has. A model the host cannot take is refused with nothing changed.
- **Every network change goes through commit-confirm**, whichever link it touches: a gateway or a default route on a service link, an MTU on a bond member or a prefix
  that covers the operators' subnet can cut the management link off as well. (Per-link policy routing arrives with slice 4; until then the host has the one default route
  per family that `default_route` names.)
- **What "previous" is.** The way back restores everything together: the keyfiles, the autoconnect state of the installer's profiles, the ownership record, the
  nftables ruleset of slice 2, and the SBC's own stored configuration (the network change is part of the configuration commit, which the store already reverts, so the
  stored configuration never describes links the host no longer has).
- **The way back survives a crash, a reboot and a dead helper.** Before anything is applied the helper writes the previous state and a **pending marker** (fsync, atomic
  rename, root only) and arms a **transient systemd timer outside its own process** (`systemd-run --on-active=<timeout>`) that reverts; the confirmation cancels the
  timer and removes the marker. A unit that runs before NetworkManager at boot reverts **whenever a pending marker is found, whatever the clock says** (the wall clock may
  not be synchronised yet, and a reboot inside the window leaves no timer). The previous keyfiles are checked before they are restored.
- **The confirmation must come over the management link.** Linux accepts a packet for the management address on any link, so a request to the management address proves
  nothing alone, and Go's HTTP server does not tell the handler the interface a connection came in on. It is enforced below the application: an nftables rule on the
  management API port accepts by ingress interface (`iifname`, slice 2) and the confirm route's listener is bound to the management link (`SO_BINDTODEVICE`). The confirm
  carries the **generation number of that apply** (a stale or replayed one confirms nothing), needs the privilege that may commit, and comes from a source that is not
  loopback. `arp_ignore=1`, `arp_announce=2` and strict reverse-path filtering narrow the weak-host behaviour on the service and HA links.

Stable NIC names by MAC are handled by the installer (a udev link file written once); the SBC only checks the MAC at apply time.

The live test creates the links in a privileged container (dummy interfaces for the NICs, a bond and a VLAN over them), applies a model, checks addresses, routes, the bond
mode and the VLAN, then applies a model with a bad management address and sees it revert, also when the helper is killed before the deadline and when the host is restarted inside the window.

## Slice 4 and 5

Several service links mean one signaling listener per link that carries signaling, a link named per trunk (the SBC then sends from that link's address with its gateway:
per-link source routing, one routing table and rule per link), and media realms per link (the media address a call gets is the one of the link its trunk is on). The
HA link is wired into keepalived (one VRRP instance per management and service link in one sync group, the HA link as the arbiter) and into the replication of the
dialogs, call slots and configuration; see the HA items of [ROADMAP.md](ROADMAP.md).
