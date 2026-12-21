# Pair review fixes: one interface, shared accounts, VM-level fencing, search

## Description

Review of the two-node lab pair found that the web interface behaved as two separate products: the switchover failed on the standby, each node had its own accounts, Recordings looked empty with no explanation, and fencing did not work on the VMs. The HA service and the signalling service did not start after a node was power-cycled. This ticket covers the fixes and the additions the review asked for (header search, VM-level fencing).

## Acceptance Criteria

- A switchover can be asked on either node; the active node decides, and a refusal is explained in plain words.
- One set of accounts, API tokens and sessions across the pair: a user created, changed or removed on the active node is valid on the standby, and a session issued on one node works on the other.
- The standby refuses changes to users and tokens with 409 and says to use the active node.
- A header search finds pages, sections, actions and every configuration field by fuzzy match, lists suggestions with their path, and on choosing one opens the page and focuses the element. It respects the user's permissions.
- The Recordings page on a standby says where the calls are; on the active node it lists calls marked for recording.
- A pair on VMs can be fenced: the IPMI fence works with a BMC that only offers cipher suite 3 (`ha.fence.cipher_suite`), and ipmitool accepts the password.
- After a reboot, or a fence power-cycle, a node starts the HA service, the signalling service and the media relay by itself and rejoins as standby; it never takes the role from an active peer.
- Calls up on the dashboard match the signalling service's own count.

## Work Implemented

- Switchover from the standby over the authenticated sync channel (`osbc-ha/switchover-request/v1`); Maintenance and Recordings pages say which node and direction.
- User, token and session replication (active to standby, encrypted frames in `internal/ha/sealed.go`, one writer, tombstones, per-user epochs, caps, never the last admin); docs/HA-REPLICATION.md.
- Header search (`search.js`, schema-driven index, permission aware).
- `ha.fence.cipher_suite` (3 or 17, ipmi only); the fence passes the BMC password to ipmitool in its environment (`-E`) because ipmitool refuses `/dev/fd/3`; `LimitCORE=0` on osbc-ha; the password is checked again on every read.
- `osbc-ha.service` has an `[Install]` section; the applier enables kamailio (and rtpengine for a local relay) after each successful apply; boot ordering drop-ins and an `ExecCondition` guard against a failed firewall; docs/OPERATIONS.md "Boot behaviour".
- Earlier in the same stretch (PRs 252 to 257): pair strip and panel, native Proxmox fence, fence form per method, management virtual address, calls-up count, staged replica apply.
- Lab: virtual BMC per VM (OpenIPMI `ipmi_sim`, cipher suite 3), fence configured on both nodes through the product, recording on the lab trunk with a fake recording server.

## Testing Needed

- Live (done on the lab pair): switchover from the standby; one login on both nodes after replication; fence of a silent peer through the virtual BMC ("the peer is silent and was fenced"), then power-on through the BMC and automatic rejoin as standby with all services running; Recordings lists live calls on the active node; header search lands on `ha.management_vip`.
- Still to run: a real power-off test with a hardware BMC (cipher suite 17); account change on the active node while the standby is quiesced and then resumed; logout propagation limits (a logout on the standby ends there only); the two lows listed in the security review of the user sync; an image build to confirm `systemctl enable` from the root applier unit and the `ExecCondition` guard on a node with a failed firewall.
