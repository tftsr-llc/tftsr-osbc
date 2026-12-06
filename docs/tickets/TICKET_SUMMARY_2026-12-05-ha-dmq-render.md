# M4.6b1: dialogs and call slots are copied to the standby (Kamailio DMQ)

## Description
A node of an HA pair keeps its calls on the peer too, so the peer can carry them on after a failover: the dialogs and the call slots are replicated by Kamailio's own DMQ over the dedicated HA link. A call younger than the replication delay at a failover may be lost (owner decision, 2026-12-05).

## Acceptance Criteria
- With an `ha` section the Kamailio configuration loads `dmq` first, listens on this node's HA address (UDP 5090), names the peer as the notification address, and turns on DMQ for dialogs and for the `calls` table only; without an `ha` section nothing of it is written.
- Only a KDMQ request from the peer's address on the replication port is handled; anything else on that port, and a KDMQ elsewhere, is dropped before any other processing.
- The firewall lets only the peer's UDP 5090 in, on the HA link.
- A call through one node is held by the other (confirmed dialog and call slot) and released on both at the BYE.

## Work Implemented
- `internal/render/kamailio.go`: the DMQ settings, the guard at the top of `request_route`, IPv6 brackets.
- `internal/render/firewall.go`: `callRule` (shares `peerUDPRule` with the heartbeat rule).
- Tests: renderer and firewall unit tests; `kamailio -c` of a pair's configuration; a live pair test (two containers) with a mutation check (without `dmqreplicate` the live test fails; without the source check the unit test fails).
- Test helper: the container start and the boot of an SBC are separate steps (`newSBC`, `boot`), so a pair can learn both addresses first.
- From the security review: `config.HADMQPort` is refused as a listen port of a pair; the guard compares addresses with `compare_ips` (IPv6 forms); `spoofGuard` drops a packet that claims the peer's address on another link; live tests of the refusals (the replication port answers nothing but the peer's KDMQ, the service port takes no KDMQ), checked by a mutation.
- Docs: `docs/HA-REPLICATION.md` (with the residual risk of an unauthenticated DMQ on the HA link), `docs/ROADMAP.md`.

## Testing Needed
- The failover tests with media (M4.7) and the alarm for a gap between the nodes' dialog counts.
- rtpengine sessions (redis replication) still open.
