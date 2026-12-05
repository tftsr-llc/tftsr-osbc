# HA gateway probe (M4)

## Description
Each node of the pair probes its upstream gateway (the tie-break of the arbiter): an ICMP echo request (IPv4 or IPv6, raw socket, `CAP_NET_RAW`) to the configured gateway address, and the gateway counts as reached only when that address answers.

## Acceptance Criteria
- An echo reply from the gateway's address with this probe's random identifier and one of the sequence numbers it sent is "reachable"; three requests are sent, spread over the timeout (900 ms by default), so one lost packet is not a lost gateway; a late answer to an earlier request counts.
- An answer from another address, with another identifier, an unsent sequence number, a non-zero code, the wrong type (a request, or the other IP version's type), or a malformed header is ignored.
- An address that cannot be a gateway (unspecified, loopback, multicast, link-local, zoned, IPv4-mapped) is never probed; a socket that cannot be opened, or a cancelled context, is "not reachable" (and opens nothing); a context that ends stops the wait.
- Live: on a real Linux, a gateway in a network namespace answers over IPv4 and IPv6, and stops answering when its link goes down or when nobody has the address.

## Work Implemented
`internal/ha/gateway.go` (`ICMPGateway`, `echoRequest`, `isEchoReply`), `gateway_test.go` (written first; mutation checks, the two survivors are covered by other checks), the live test `TestLiveTheGatewayProbe` and a `ping` command in `test/halab`.

## Testing Needed
Security review. The program that wires it into the node (`cmd/osbc-ha`) is the next slice.

## Security review (round 1) and what was done
Found and fixed: the probe went out whichever link the routing chose, so a node cut off from the service network whose default route led to a router that reaches the gateway's address would still be answered (the split-brain case; the live test showed `reachable true` before the fix): the socket now has a hop limit of 1 (the gateway is on the link by configuration), and the live test builds exactly that topology (a real ping is answered through the router, the probe is not); the 16-bit identifier could be guessed in the window by a host on the segment: the data of the request now holds 16 random bytes that the reply must carry back, compared in constant time; the ICMPv4 checksum of a reply is checked (the kernel does not for raw sockets); a timeout under 30 ms (nothing to wait for) is the default; a read error that is not the end of the time is not read again at once. Removed: the IPv4 header strip (Go has taken the header off already).
Documented limits: a host that can spoof the gateway's address on the segment (ARP/ND) defeats any ICMP probe; the gateway must answer pings (a VRRP backup, or control-plane policing, can make it never answer); `ha.gateway` cannot be link-local (`interfaces[].gateway6` can): use the router's global or IPv4 address. Not done, noted: kernel ICMP filters (the rendered firewall caps and filters ICMP before the socket sees it); the caller (`Node`) acts on a single failed probe (three requests in 900 ms) at once: the hold-down covers the hand-over, but requiring several failed probes in a row is open for the program slice.
