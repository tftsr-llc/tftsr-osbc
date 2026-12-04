# HA virtual addresses (M4.3)

## Description
The active node of the pair holds the virtual IPs. Owner decision (2026-12-04): the HA service itself adds and removes them as the arbiter says (Promote after the fence, Demote), with no keepalived and no VRRP election, so there is one decision-maker.

## Acceptance Criteria
- Take adds every address that is not there, announces every one (gratuitous ARP, unsolicited neighbour advertisement), is safe to repeat, and never leaves half of the pair held after a failure.
- Release removes what is held and goes on after an error.
- Held says whether all are there; a failed query is an error and not a no.
- Only a checked interface name and a parsed address ever reach a command; unusable addresses (network address, unspecified, loopback, multicast, link-local, IPv4-mapped) are refused.

## Work Implemented
`internal/ha/vip.go` (`Holder`: `Take`, `Release`, `Held`, over a `Net` interface) and `internal/ha/vip_exec.go` (`IPNet`: `ip addr add/del/show`, IPv6 with `nodad`) and `internal/ha/announce*.go` (the gratuitous ARP frames, request and reply, and the unsolicited neighbour advertisement with its checksum, built by pure functions and sent on raw sockets, Linux only; no `arping` or `ndsend`). Tests with a fake `Net` and a command recorder, written first; mutation checks (one survivor, equivalent: the first query error versus all of them). The ROADMAP M4.3 line is rewritten to this method.

## Testing Needed
A live test in the Docker lab (two containers, the address moves, the peer's ARP table changes) belongs with the service that runs the arbiter (M4.7). Packaging must add `arping` and `ndsend` (ndisc6) to the image. Security review: pending at the time of writing.

## Security review (round 1) and what was done
Fixed: the rollback ran on the context that may have ended (the first address stayed held), now a context of its own, with its errors joined; every address is added before any is announced (a switch never learns an address that is then taken away, and N addresses no longer take 2N seconds in sequence); a Take and a Release never interleave (a mutex); an announcement failure is an `ErrAnnounce` so it is not taken for a failed take; every command has a time limit and a wait delay (a grandchild holding the pipe cannot hold the failover), `arping -w 3`; the programs are found in fixed directories, must be root-owned and not writable by others, and run with a minimal environment (`PATH` and `LC_ALL` only); the address check also refuses the broadcast address, a prefix shorter than /8 or /48 (it would route the world over the link), ::/96 and a repeated address; `Has` parses the addresses (the system prints some in another form), flags an address held with another prefix and one that failed duplicate address detection.

## Requirements for the service that calls it (M4.3 rest, recorded in the ROADMAP)
Release before joining the pair at start (a failure is not ready), a stop hook that removes the addresses (they outlive the process: a crash must not leave two holders), a periodic `Held` check (a standby that holds one releases it; an active node that lost one takes again), `net.ipv4.conf.*.promote_secondaries=1` (deleting a primary address would remove the node's own), ambient `CAP_NET_ADMIN` and `CAP_NET_RAW` in the unit, and retrying a failed announcement. `nodad` is safe only because the peer is fenced before the take. Open: `ndsend` is not in current Debian, Ubuntu or RHEL and Debian's `arping` has other options than iputils': either package them with the image or send the gratuitous ARP and the unsolicited advertisement natively in Go (a raw socket); this is the next slice.

## Native announcements and the live test
`ndsend` is not in current distributions and `arping` has two incompatible variants, so the announcements are built and sent by the service itself (stdlib only, `AF_PACKET` and a raw ICMPv6 socket with hop limit 255 bound to the address; it needs `CAP_NET_RAW`). Unit tests check the frames byte for byte and the ICMPv6 checksum. The live test (`internal/ha/vip_integration_test.go`, helper `test/halab`) runs in a privileged container on a veth pair: the addresses are added with the real `ip`, a listener on the other end sees the ARP request and reply and the advertisement (hop limit 255, override flag, from the address), a second take is safe, and the release removes the virtual addresses and keeps the node's own.

## Security review of the announcements (no blockers)
Fixed: the raw sockets are close-on-exec (a child process must not inherit a socket opened with `CAP_NET_RAW`); the pause between the two rounds ends with the context and there is none after the last round; the ARP socket receives nothing (protocol 0); frames are padded to 60 bytes; `Announce` announces only an address that is on the interface (a gratuitous ARP for another address would poison the segment's caches); a refused raw socket says it needs `CAP_NET_RAW`; the lab helper checks its arguments; the lab directory is in `.gitignore`; the live test is part of `make integration`. Verified correct by the review: the ARP frame and the advertisement byte for byte, the checksum (the kernel recomputes it), hop limit 255, interface index and zone, VLAN and bond sending, binding to an address added with `nodad`. Documented, not changed: a link with no carrier does not produce an announcement failure; a point-to-point address (`peer` in `ip` output) is not understood by `Has`; big-endian hosts are not supported.
Requirements for the unit that runs this: `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW` (ambient, so the `ip` it runs has them), address families AF_PACKET, AF_INET6 and AF_NETLINK allowed, and none of the capability-dropping hardening of the other units.
