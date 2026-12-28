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
| 2 | `nftables` rendered per role, installed and loaded with the configuration (and at boot), and a live test that scans each link from outside and finds only its role's ports. | built |
| 3 | The host's network configured from the model (bonds, VLANs, addresses, gateways, MTU) through NetworkManager, applied with commit-confirm so a mistake reverts. | built |
| 4 | Several service links in the signaling: a listener on each, a link chosen per trunk, media realms per link (the per-link source routing). **Built so far:** the listeners and the sending address per trunk (`listen.addresses`, `trunks[].local_address`); open: media realms, source routing. | built |
| 5 | The HA link in the HA and replication work (M4). **Built so far:** the heartbeat rule on the HA link and on the management link (the second path), the replication port (TCP 7912) and the virtual addresses; open: the encrypted HA link. | open |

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
| `allowed_sources`, `https_port`, `ssh_port` | The management link only. **`allowed_sources`** (required, at most 64): the addresses and CIDRs that may reach the API and SSH on this link, IPv4 or IPv6, no host name, no network wider than /8 (IPv4) or /32 (IPv6), no host bits, each once. A management link nobody may reach is refused, so a configuration cannot lock the operator out by leaving the list empty. `https_port` (8443) and `ssh_port` (22) are the ports of the management API and of SSH. |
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

## Slice 2: the firewall (built)

`nftables` is rendered from the same model, in one file (`/etc/osbc-firewall/osbc.nft`, from `internal/render/firewall.go`) that creates, deletes and makes again the table
`inet osbc`: nft reads one file as one transaction, so there is no moment without rules, a file nft refuses changes nothing, and **nothing but our table is
touched** (a table of the host's own stays). A configuration without `interfaces` renders no file, loads nothing and leaves the host's firewall alone; one that had
interfaces and no longer does has the table removed.

**Rules are keyed on the ingress interface, not on the link's network** (an operator reaches the management link through its gateway from other subnets). The input
chain drops by default: loopback, established and related traffic are accepted, invalid packets dropped, and each link with a role jumps to its own chain. **A packet
from any other interface** (a NIC that only carries a bond or a VLAN, or one that appeared later) **is dropped by the policy**, and the forward chain drops what comes from or goes to these links (the host's other interfaces, containers with published ports, are not ours to stop). Each link's chain ends in a drop, so a rule added later cannot open a link by accident.

| Role | What its chain accepts |
|---|---|
| every link | ping and the ICMP errors path discovery needs (rate limited), IPv6 neighbour discovery from any source, link-local included, and MLD from link-local sources (a switch with MLD snooping must hear us). Router advertisements only on a link with `gateway6`. Never router solicitations or redirects. |
| `management` | TCP to `https_port` and `ssh_port`, **from the `allowed_sources` only, to the link's own addresses only**. Nothing else, except the second heartbeat path of an HA pair (UDP 7911 from the peer's address on that path to this node's). With an `snmp` section also UDP to its port, from its own `allowed_sources` only. A stateless drop of those ports from any other source stands **before** the established rule, so a session that was open when the sources changed does not outlive its source. |
| `service` | on the address of `listen.address` when it is this link's, when the link carries signaling: UDP, TCP to the configured SIP ports; on the `rtpengine.media_addresses` that are this link's, when it carries media: UDP 16384 to 65535 (the relay's port range). Both only to the address that carries them: the SIP port is not open on the media address, nor the media range on the SIP address. |
| `ha` | ping and neighbour discovery, and the pair's heartbeats: UDP port 7911 from the peer's address on the HA link to this node's address on it, and new TCP connections to port 7912 (the replication of the configuration) from the same address to the same address, only when the configuration has an `ha` section. The sync port is open on this link only, not on the second path. |

**The management address of a pair** (`ha.management_vip`, see [CONFIG.md](CONFIG.md#ha-a-pair-of-sbcs-a-paid-feature)): the active node holds one more address on the management link, so that the GUI, the API and SSH always reach the active node. For the firewall it is one of the management link's own addresses on both nodes: the management ports are accepted to it from the `allowed_sources` only, the stateless drop from other sources stands before the established rule, and a packet for it that arrives on another link is dropped by the weak-host guard. The standby does not hold the address, so nothing is routed to it and nothing answers there. What is sent from it goes by the management link's table, like what is sent from the link's own addresses. SSH to it reaches the active node's `sshd` (the host key is the node's own: the two nodes have different host keys, so a client sees a changed key after a switchover unless the same host key is installed on both).

Because every rule names the link's own destination addresses, **a packet for the management address that arrives on a service link is dropped** (Linux would
accept it: it uses the weak host model); this is also what makes the confirmation of slice 3 provable over the management link.

**How it is applied.** The file (`/etc/osbc-firewall/osbc.nft`, root only: the distribution's own `/etc/nftables` is left alone) is one of the installed files of a
configuration commit (`internal/deploy`). The unit `osbc-firewall.service` owns the rules: it checks them (`nft -c`) and loads them, and stopping it removes our table.
The root helper only asks systemd (`systemctl reload-or-restart osbc-firewall.service`), so **the helper holds no capability of its own** and the Kamailio check it
runs has none either; the unit has `CAP_NET_ADMIN` and nothing else.

1. **The host is checked first**, with nothing installed: every link with a role must exist on this host and have each address the model gives it. Rules written for
   a NIC the host does not have would drop everything.
2. The files are installed, Kamailio's own check runs, and the unit loads the rules (checked first; a refusal, or a failed load, takes the files back out and leaves
   the rules that were in force). Then the services restart. If a service does not come up, the previous files are put back **and the previous rules are loaded
   again from them** (or our table removed if there were none); when the files could not be put back, the rules are not touched and the error says so.
3. **A change of the rules alone restarts nothing**: it does not touch the signalling, and a restart drops its calls.
4. **An apply that changes nothing loads the rules again** (nft takes the file as one transaction, so this is harmless): it puts them back after something flushed
   the ruleset, or after the helper was stopped between installing the file and loading it.
5. At boot the unit loads the file before the network comes up (`Before=network-pre.target`), so no link is up without its rules. If the file is refused at
   boot the unit fails and the host comes up **without** our table (fail open): this cannot happen to a file that was loaded, but it can after a crash between
   installing and loading; the next apply of the configuration loads the file again.

**Cutting yourself off.** The rules can lock the operator out in a way nft cannot tell (a source list without the operator's own network, a `https_port` that is not
the port `osbc-api` listens on, a `ssh_port` that is not sshd's; the same list must also hold the Prometheus scrapers of [MONITORING.md](MONITORING.md)). The model
refuses what it can see (no sources, sources of a family the link has no address for) and the host check refuses a model the host does not have. For the rest,
**commit a change of the interfaces with `confirm_seconds`** ([API.md](API.md)): if nobody can confirm, the stored configuration goes back by itself and its rules
are loaded again. Slice 3 adds a revert that does not depend on the API, and makes the confirmation mandatory for a change of the interfaces.

Known and accepted (slice 3 made the confirmation mandatory for a change of the interfaces):
- `https_port` is not compared with the port `osbc-api` really listens on (`-listen` in
  `osbc-api.conf`) nor `allowed_sources` with the client that commits.
- A session that was open before a commit and stays open (a browser's keep-alive) can still send the confirmation after a rule change cut every new connection;
  the CLI does not keep connections open. Confirm from a new connection.
- After a failed commit that loaded rules for a configuration that had no interfaces, our table stays loaded until the next apply or reboot.
- If the host's NICs are renamed, the boot unit loads rules that name links that are not there and everything is dropped. **The way out is the console: boot once
  with `osbc.firewall=off` on the kernel command line** (the unit then does not load the file), fix `interfaces`, apply. `nft delete table inet osbc` removes the rules
  of a running host.
- The 100/s limit on ping is shared by all sources; broadcast and multicast to the SBC are dropped (not needed: the HA service uses no VRRP, see [ROADMAP.md](ROADMAP.md) M4.3);
IPv6 router advertisements are taken only on a link that has `gateway6`, until slice 3 turns them off in the host.

**Tested.** Unit tests render the rules for every shape of layout and read the text (each link's chain, the ports on the right addresses, IPv4 and IPv6 sources, the
HA link, the NICs with no role, the packaging unit and capabilities). The live test (`make integration`, `internal/render/firewall_integration_test.go`) puts the SBC
on three Docker networks (management, service, HA) with a client on each, runs listeners on every probed port, **checks that without rules every port answers**, loads
the rules, and scans each link from outside: the management link shows the API and SSH port to the allowed source and nothing to another source on the same network,
the service link shows its SIP ports and the media range and nothing else, the management address reached through the service link shows nothing, the HA link shows
nothing, a connection the SBC starts itself gets its answer, ping is answered on every link, and with the table deleted the scan finds everything open again. The rules of
a model with IPv6 are checked by nft (the lab's networks are IPv4).

## Where media may come from

A media port of a call is open to the whole network the link is on, and by default the relay takes what comes to it: it has to, because many parties send from another
address than the one they signal. **So anyone who can reach the media ports can speak into a call, and can take over the audio of a party that is silent.** **Media is therefore closed to everything but trusted endpoints**: each trunk says where its audio comes from, and the firewall lets in nothing else. Text (MSRP) has a check of its own.

Two things limit this, for each trunk and, in `security`, for the callers that are no trunk. **Both can silence a party they do not fit.**

**The statement.** A commit needs every trunk to have `media_networks`, or `media_from_sip_addresses: true` (its audio comes from the addresses its SIP comes from: `host`, `alternates`, `sources` and proxy sets), and `security` the same when there are `allowed_sources` or a rule that admits calls. An address that audio comes from and that is missing is a call with no audio, a 911 call too: ask the carrier for its media nodes. Only a commit asks: a rollback, the console's network commands, replication and the start of a stored configuration do not. A stored configuration without the statement runs as before, its media ports open, with the warning `media_not_stated`, until its next commit.

**1. The firewall** is what to rely on first: it stops a stranger in every part of the call, for RTP and RTCP, and a party may still change its address inside what is listed. It lets in, at a media address, the union of what every user of the address states: `media_networks`; with `media_from_sip_addresses`, the SIP addresses; and the elements of [proxy sets](CONFIG.md#proxy_sets-named-lists-of-trusted-addresses) that carry `rtp` or `t38`, with their source ports when the element carries no SIP. The address is closed only when **every** trunk that can use it has stated (a trunk with a host name can call in on every listener, so it counts at the media address of each), and `security` too where such callers exist. Otherwise it stays open and `media_not_stated` names who has not said. An address nobody uses stays open (note `media_address_unused`). An address the relay already sends to is let in even when it is missing, as the answer to an open flow. A recording server's reports (RTCP) come in the same way once the relay has sent it its own.

**What stays open.** With `security.media_from_sip_addresses` and a source that is every address (`0.0.0.0/0`, `::/0`), the ports those callers use stay open (warning `media_ports_open`), and a commit is refused. Without an `interfaces` section the SBC writes no firewall, so the media ports (16384 to 65535, UDP) and the signalling ports accept packets from any address whatever the trunks say (warning `media_unfiltered`), and so does a relay on another host. Somebody who can send with a false sender address from inside a listed network is not stopped. MSRP is not part of this filter (it has its own, above).

**Host names** in the lists are looked up by `osbc-mediafw`, every 10 seconds while a media address is closed, with the trust times of SIP: 24 hours while the name servers are silent, 1 hour after an answer that no longer has the address. What `osbc-dns` trusts for SIP is let in as well, so an address that may signal may send audio, also during an outage of DNS. Their addresses are kept in nftables sets, written to `/etc/osbc-firewall/names.d` so that a load of the rules has the last ones. A change of addresses in DNS takes up to the time of the record's next look to be followed, and a name with no address at all lets nothing in: alarm `media.filter`. Packets that are refused are counted; 500 or more in a minute raise `media.dropped`. Both are in [ALARMS.md](ALARMS.md).

**A change of what a media port takes is taken at once, by the calls that are up too** (it is a firewall rule, not a part of the call). So a commit or a rollback that closes a media address or narrows one, while calls are up on a node that is not the standby, asks for the phrase of live audio, as a restart of the relay does ([HA-REPLICATION.md](HA-REPLICATION.md#actions-that-would-cut-audio)). It counts every call that is up: which of them send from outside is not known. A widening does not ask. A commit with a time to confirm that goes back by itself asks nobody, also when going back narrows. An upgrade of the SBC closes nothing that was open: a stored configuration has no statement yet, and one whose lists were complete was closed before.

**2. `media_source` tells the relay which address of a call counts:**

| `media_source` | The relay takes a side's packets | Fits | Goes silent |
|---|---|---|---|
| `any` | from anywhere, and sends to the address it learned (to the signalled one until then) | every peer; the only choice for one that is not known well | nobody who is heard today |
| `learned` | from the address it learned, until the next offer or answer | a peer behind NAT that keeps its address for the whole call, **with** `media_networks` | a party whose address or port changes without a re-INVITE: both directions. And a party for whom a stranger sent first: both directions |
| `signalled` | from exactly the address and port in the SDP | a carrier or gateway with fixed media addresses that sends from the port it receives on | a party behind NAT, or one that sends from another port or address than it signals: both directions, from the start |
| `follow` | from anywhere, and sends to where the last packet came from | only a party behind NAT whose address changes without a re-INVITE (note `media_source_follow`) | nobody, but a stranger takes over the audio while he sends, and some parties that move hear about every other packet: see below |

**`follow` is right in one case only.** The relay remembers the best address a party ever sent from (the signalled one, then the same host, then the same port, then any other) and goes back to it after each packet from a
worse one. So a party gets all of the audio after a move when its NAT changes the port, or keeps the same port before and after. One that is not behind NAT, or whose NAT kept the port first and then not, hears about
every other packet (measured: 71 and 64 of 150). With `any` each of them hears nothing until the next re-INVITE. A party that sends a re-INVITE when it moves needs only `any`.

What a stranger who reaches the port can still do (plain RTP, or SRTP that is passed on as it is; for SRTP that the relay decrypts see below):

| When he sends | `any` | `learned` | `signalled` | `follow` |
|---|---|---|---|---|
| before the party's first packet, or after a re-INVITE while it is silent | hears the other side and is heard | hears and is heard | nothing | hears and is heard |
| the same, and he goes on for more than 3 s after the last offer or answer, or begins after that | the same, and **the party does not hear the other side until the next re-INVITE** | the same, and **the party is silent both ways until the next re-INVITE** | nothing | hears and is heard until the party sends |
| in the first seconds, in mid-call, after a pause | is heard | nothing | nothing | is heard, and takes part of the audio |
| RTCP in mid-call | gets through | nothing | nothing | gets through |

**Every re-INVITE opens the chance again** with `any`, `learned` and `follow`: the relay learns the address of both sides anew after each offer and answer, whichever side sent it. A party that talks at that moment keeps its audio.

**SRTP that the relay decrypts** keeps out a stranger who only finds the port: a packet without the call's key is thrown away before its address is looked at. It does not keep out one who **sees the traffic** and sends the
packets of a silent party again from his own address, because their key is good. What he is sent is encrypted, and he cannot open it, but the party is not sent it:

| Repeated packets of a silent party | `any` | `learned` | `signalled` | `follow` |
|---|---|---|---|---|
| in mid-call | the other side hears the repeat | nothing | nothing | the other side hears the repeat, and he is sent the audio while he sends |
| for more than 3 s after a re-INVITE | the other side hears the repeat, he is sent the audio, and the party hears nothing until the next re-INVITE | the same, and then the party is silent both ways until the next re-INVITE | nothing | the other side hears the repeat and he is sent the audio; the party has it back when it talks |

The choice goes with every offer and answer of its side, also after a re-INVITE, and is copied to the other node of a pair with the call. A call that comes in is taken for a trunk's by its address; trunks that send from the same
address and have different choices get `any`. So do the calls that come in from a trunk with a host name and no `sources` (the warning `media_source_caller_any` names these trunks). So does a call from an address that is known only because a host name resolved to it (a trunk's or one of `allowed_sources`): the SBC does not know there which name it was. When a name
resolves to an address that is written for another trunk, the other trunk's choice counts. A change of the setting is for new calls. These tables are measured with the relay this product ships (`internal/relay/mediasource_integration_test.go`), and through the whole SBC
(`internal/render/mediasource_integration_test.go`), with forwarding in user space; with the kernel module they were not measured.

**Before you leave `any`:** ask the carrier in writing for its media networks, whether it sends from the address and port in its SDP, and whether it can move media without a re-INVITE. Try the setting on a trunk that carries no emergency
calls, and watch `media.source.unexpected`: with `learned` and `signalled` it also tells of a real party that is refused.

**What is seen.** `osbc-reaper` asks the relay about each call once a minute (`list`, then `query` for one call at a time: about 3 s for 6000 calls) and raises `media.source.unexpected` and `media.source.changed`
([ALARMS.md](ALARMS.md)), and `media.source.changed.emergency` (major) when it is an emergency call. **With the relay this product ships, a stranger who sends beside the party of an `any` or `follow` side raises
nothing:** it does not count packets from a foreign address, and it lists no RTP sources (`ssrc-reporting = none`, so that no answer of it is too large for a datagram, [SDP-LIMITS.md](SDP-LIMITS.md)).
`unexpected` then tells of what a `learned` or `signalled` side threw away, and `changed` of an address that moved. A relay that lists the sources (not the shipped one) also shows a second stream number
(SSRC) beside the first, also when the number changes with every packet. When there are more than 200 calls in doubt in one run, emergency calls are looked at first, and the rest at a later run.

**What is not seen:**

- With the shipped relay, anything a stranger adds to an `any` or `follow` side that does not change where the relay sends. With a relay that lists sources, a stranger who copies the stream number (SSRC) of the
  party while the party sends too.
- A stranger in the place of a party that has been silent **from the start of the call**: to the relay he looks like a party behind NAT. The same after a re-INVITE that gave the party a new address.
- What lasts less than about a minute, and anything in RTCP.

The closed media ports stop a stranger outside the lists in all of these, the alarms do not. An exact count would need a change in the relay.

## Slice 3: the host's network (built)

**Decided: NetworkManager** (the default on Rocky Linux 9). The SBC writes a keyfile for each link, `osbc-<name>.nmconnection`, mode 0600, in
`/etc/NetworkManager/system-connections` (`internal/hostnet`), and applies it with `nmcli connection reload` and `nmcli connection up`.

- **What the keyfiles say is pinned, not left to NetworkManager's defaults.** Addresses are `manual` (no DHCP, no `auto`), `ignore-auto-routes` and `ignore-auto-dns`
  are on, IPv6 is `manual` when the link has an IPv6 address and `disabled` when it has none (so a router advertisement cannot give a service or HA link an address or a
  default route), and **every link has `never-default=yes` except the one that `default_route` names** (NetworkManager makes any connection with a gateway a
  default-route candidate otherwise). A bond is written with its mode, its members as ports of it (`master=`), a VLAN with its tag and parent, the MTU and a NIC
  pinned by its MAC. Everything is written from parsed values; a name or address that is not one is refused, never written.
- **Ownership is by record, not by name.** The record (`/var/lib/osbc-hostnet/record.json`, written with fsync and an atomic rename, root only) names the connections
  the SBC made (their UUIDs, which are derived from the link name, so the same link has the same UUID every time). Only those are changed or removed: **a keyfile an
  administrator named `osbc-x` is never taken for the SBC's** and a keyfile that is there and not in the record is not overwritten (the apply is refused). **A
  damaged record is never rebuilt by matching names**: every change is refused until the operator adopts the connections. An **empty model leaves the host alone**:
  nothing is changed or removed.
- **Every change of the network can be undone, outside the process that made it.** Before anything changes, the manager writes a **pending marker** (the previous
  files and the previous record; fsync, atomic rename, root only) and arms a **transient systemd timer** (`systemd-run --on-active=3900s --unit=osbc-hostnet-revert`)
  that runs `osbc-apply hostnet-revert`. If the timer cannot be armed nothing is changed. A command that fails undoes the change at once. The confirmation carries a
  **tag, the digest of the configuration**, so a stale or replayed one confirms nothing; it removes the marker and stops the timer. At boot **`osbc-hostnet-boot.service`
  runs before NetworkManager and reverts whenever a marker is found, whatever the clock says** (the wall clock may not be synchronised yet and a reboot inside the window
  leaves no timer); it puts the files back and talks to nothing, and NetworkManager reads them when it starts. A new change while one waits first undoes it, so it goes on
  from what was confirmed (this is what the revert of a commit that nobody confirmed does: it applies the previous configuration).
- **The confirmation is the commit's.** The timer's 65 minutes are longer than the longest commit-confirm of the API (an hour): the change normally ends by that one
  and the timer is the backstop for a service that is not there. **A commit that changes `interfaces` is refused unless it has `confirm_seconds`**; the API's confirm
  then also confirms the network (through the spool, with the digest of the running configuration), and a commit that is reverted, a rollback and the recovery of an
  interrupted change confirm the network of the configuration they go back to. The first configuration, which has nothing to go back to, is confirmed at once (the
  first-boot setup has the console). An applier that does not manage the network (an `osbc-api -root` test run) never asks for this.
- **The order of an apply.** The network first (so that the links the rules name are there), then the files and the rules of [slice 2](#slice-2-the-firewall-built),
  then the services; whatever fails after the network was changed puts the network back. The firewall's host check runs after the network step and only when the rules change.
- **A model the host cannot take changes nothing**: every ethernet link must be a NIC the host has (and have the hardware address the model pins), or the apply is
  refused before anything is touched; the activation of a link that carries an address and fails undoes the whole change. A bond's member or a VLAN's parent that does
  not come up (no carrier, the cable is out) does not fail it: the link with the addresses is what counts.
- **The processes that change the network exclude each other.** The helper, the timer's unit and the boot unit are separate processes: each holds a lock on the state
  directory for as long as it works, so a revert cannot run in the middle of a confirmation or of the next change.
- **A confirmation is true or an error.** The record keeps the tag of the change the host has. A confirmation of the change that waits succeeds; of the one the host
  has (confirmed before, or a configuration that left the network as it was) succeeds; **of one the host already reverted (the timer or a reboot got there first), or never
  made, is refused**, and the commit that asked goes back by itself. The revert of a commit on a configuration with no interfaces undoes the change that waited too.
- **The revert is complete whatever happened before it.** The marker names the links the change makes, so their keyfiles are removed even when the record was never
  written; the marker and the record are checked like the record is before anything is written from them; the record is rewritten only when every file was put back; the
  links come up bonds first, then NICs, then VLANs; the revert of a failed change has a context of its own; a revert that fails is tried again by a second timer. A
  damaged marker is kept as `pending.json.damaged-<time>` and reported, so it blocks one change and not every change after it.
- **A rollback to another network is not made at once**: a version whose interfaces differ from the running ones is put in the candidate and committed with a time to
  confirm (the host may not fit it any more). The first configuration is applied and confirmed at once: it has nothing to go back to, and setting up a host from nothing is done at the console.
- **The units are small.** The boot unit has no capability, no network and a system call filter; the revert the timer runs is sandboxed (`ProtectSystem=strict`, only the
  two directories writable); `nmcli` runs with `LC_ALL=C` and a missing connection is recognised by its exit status, not its wording.

- **A timer is armed for one change.** It carries the tag (`hostnet-revert -tag T`) and reverts only that change, so one that fires late cannot undo a later one; every
  change and confirmation stops the timers of the earlier ones, and a revert that fails arms a retry on a unit of its own. A pinned MAC is compared with the NIC's
  **permanent** address (a member of a bond has the bond's address now). The NICs are checked for the links that change, so a revert is never refused for a NIC that went
  away since. A revert ends when the files, the record and NetworkManager's reload are done: a link that does not activate again is a warning, not a marker that
  blocks every later change.

Known and accepted in this slice:
- **A commit without `confirm_seconds` that leaves `interfaces` alone is confirmed at once, even if the host's network changes with it** (the keyfiles are rewritten
  because the rendering changed in an upgrade, or an administrator edited one of ours). After an upgrade of the SBC, commit once with `confirm_seconds`.
- **A reboot inside the window** puts the keyfiles back at boot, but the rules of the firewall unit are those on disk and the API's pending commit stands until its
  deadline (at most an hour); a confirmation of it is refused. If the rules name links the reverted network does not have, the host drops everything until the commit
  reverts: boot once with `osbc.firewall=off`, or `nft delete table inet osbc`.
- A damaged marker is moved aside and reported and blocks one change; the backstop for that change is gone. A bond whose members all fail with "no carrier" is not
  detected as a dead bond by the change itself, only by the missing confirmation.
- Records and markers of an earlier build of this branch (before `kind` was written) are read as damaged; nothing was released with them.

Not done in this slice: another profile of the administrator or the installer that binds the same NIC under another file name is not detected (two profiles compete at boot by priority), the installer's own profile of a NIC (it competes with ours on the same device) is not set to autoconnect off, and `ssh_port` and `https_port`
are still not compared with what sshd and `osbc-api` listen on. Stable NIC names by MAC are handled by the installer (a udev link file written once); the SBC only
pins the MAC in the keyfile.

**Tested.** Unit tests render every shape of model and exercise the manager with a fake `nmcli` (the order of the timer and the files, the confirmation and its tag,
the revert, a failing command, the administrator's keyfile, a damaged or lost record, an empty model, an unchanged model, a change that supersedes a waiting one, the
revert before NetworkManager runs). The live test (`make integration`, `internal/hostnet/lab_integration_test.go`) runs the real manager against **a real
NetworkManager in a privileged container** with four NICs: it checks the addresses of a 802.3ad bond, a VLAN (tag, MTU, two IPv4 and an IPv6 address) and an HA NIC with
no IPv6, that the default route is the service link's alone although the management link has a gateway, that the administrator's keyfile is untouched, a change that
nobody confirms and is reverted (by the revert the timer runs, and by the boot revert with NetworkManager stopped and started again), and a model NetworkManager cannot
activate, which is undone at once. (The container has no systemd, so the commands that arm and stop the timer are recorded instead of run, and the test plays the
timer; `systemd-analyze verify` reads the units.)

## Slice 4a: several listen addresses and a sending address per trunk (built)

`listen.addresses` adds SIP listeners (each an address of a service link that carries signaling) and `trunks[].local_address` names the address a trunk is called from, so a PSAP trunk and a carrier trunk
can be on different links, in different address families, on one SBC. Kamailio opens a listener for every address and transport; the trunk's messages leave by the socket of its local address and the caller's
by the socket its INVITE came in on, both remembered for the dialog (the kernel's route would pick the link's address, not the one the other side knows); the firewall opens the SIP ports on every listen
address of a link; the TLS profile exists for every TLS listener. **Still open in slice 4:** media realms (the media address a call gets is that of its trunk's link: today RTPEngine picks) and
per-link source routing (one routing table and rule per link in the NetworkManager keyfiles). **Tested:** unit tests of the model, the rendered script and the firewall; a live test that a trunk with
`local_address` 127.0.0.2 is called from it and a whole call through it completes (ACK and BYE follow the dialog's sockets), and Kamailio's own check of the configurations.

## Slice 4c: a routing table for each link (built)

The host has one default route (the link `default_route` names), so what the SBC sends from the address of another service link would leave by the default link and the carrier on that link would not see it. A link that has
a role, a gateway and is not the default route gets **a table of its own** in its NetworkManager keyfile: its default route through its gateway **and its own networks** in that table (`routeN=<prefix>` with
`routeN_options=table=<n>`, the same for IPv6: a default alone would send even what is for a neighbour on the link through the gateway, and a stateful gateway sees half of every conversation), and a rule
`from <each address of the link> table <n>` at priority 10000, before the main table. The connected route stays in the main table too, so the link's network is reached from anywhere; the link has `never-default`, so the main
table keeps the one default route. The management link, with a gateway and not the default route, has its own table too: the API's answers go back by its gateway. **The table number comes from the link's name** (28000 to 29999,
the next free one when two names meet), so adding or reordering links renumbers nothing (a renumbering would give two links one table for a moment). The revert takes the rules and the tables away with the keyfiles.

**A change of how the network is rendered is a change of the network.** The store keeps the digest of the network files of the configuration whose network was confirmed; a commit whose files would differ (another `interfaces`, or an
SBC that renders differently since an upgrade) needs a time to confirm, so the first plain commit after an upgrade that changed the routing is refused until it is committed with `confirm_seconds`.

**Spoofing across links.** The input chain drops, before the established rule, what comes in on a link for an address of the host that is not the link's own (`fib daddr type local`): the weak host model of Linux would accept it,
and a packet that names the address of an established flow of another link could ride it. With the binding of a trunk's source to the trunk's own address (a trunk with a host name needs `sources` once there are several
listen addresses), a spoofed trunk source on another link is nobody. The allowed sources stay global.

**Tested** live against NetworkManager: the rules, the tables with the default and the connected routes, `ip route get ... from <address>` for each link (the default by the gateway, a neighbour straight, an operator on the
management network answered straight), the one default route, the tables empty after the revert; and against Kamailio that a trunk's source is trusted on its own address only. Not tested: an IPv6 trunk bound to a listener
(Kamailio prints `$si` and `$Ri` in the compressed lower-case form, as the keys are written, as far as it was seen: a mismatch would fail closed).

## Slice 4b: media realms (built)

The media address a call gets is the one on the link of the side it goes to. When one family has several media addresses each is an interface of the relay with a name (`m0`, `m1`, ... in the order of `media_addresses`), the caller's
realm is that of the media address on the link its INVITE came in on (same family), the trunk's is that of its `media_address` (or of its local address), and every offer and answer carries `direction=<from realm>
direction=<to realm>` with the `address-family` of the side the SDP goes to; a call whose realms are not known is not relayed. The firewall of a link opens the relay's port range on the media addresses of that link. **Tested** live
against Kamailio and RTPEngine: two media addresses, the trunk with `media_address` 127.0.0.2 receives 127.0.0.2 and the caller 127.0.0.1. **Not tested live:** two media addresses on two real links (the container has one address
of its own), and a caller that comes in on an IPv6 listener.

## Capture feed

A feed of the `capture` section may name an `interface` (a link whose role is `management` or `service`). The firewall then adds an `output` rule for every IP literal
receiver: traffic to it leaves by that link only and is dropped on any other. A feed without `interface` is not restricted. The receiver's address is validated like a
trunk's (see [CAPTURE.md](CAPTURE.md)).

## Slice 4 and 5

Several service links mean one signaling listener per link that carries signaling, a link named per trunk (the SBC then sends from that link's address with its gateway:
per-link source routing, one routing table and rule per link), and media realms per link (the media address a call gets is the one of the link its trunk is on). The
HA link is wired into our own HA service `osbc-ha` (no keepalived, no VRRP: it holds the virtual address of each management and service link, and the HA link carries a heartbeat) and into the replication of the
dialogs, call slots and configuration; see the HA items of [ROADMAP.md](ROADMAP.md).
