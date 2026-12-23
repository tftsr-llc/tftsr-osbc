# HA: the fence waits long enough for a slow power-off

## Description
After a node is told to power its silent peer off, it reads the power state until it says "off". It gave up after 10 reads (about 10 seconds), although a fence may take 45 seconds. A server can take longer than that to go off after its controller has accepted the order. The fence then counted as failed, and a fence is tried once per loss of the peer: with `on_fence_failure: hold` the standby waited for an operator, with the peer off and no node taking calls. Found by testing the Redfish fence against a Redfish service that was not written for this project (the emulator of OpenStack), whose systems take 1 to 11 seconds to go off.

## Acceptance Criteria
- A peer that goes off 25 seconds after the order is confirmed off, with each method (IPMI, Redfish, Proxmox).
- The whole fence still ends within 45 seconds; the reads fit in it. The stop time of the service, which counts the 45 seconds, is unchanged.
- The Redfish fence works against an independent Redfish service: a wrong system, an unknown system, a wrong user and a certificate that is not trusted are refused and change nothing; the right system goes off and no other.
- A gateway that is lost while a fence runs and fails is seen before the node decides: with `on_fence_failure: promote` it does not take over without a gateway.

## Work Implemented
- `internal/ha/fence.go`: up to 30 reads, a second apart (was 10), for the three methods.
- `internal/ha/fence_slow_test.go`; `internal/ha/redfish_integration_test.go` (build tag `integration`, needs Docker and the Internet).
- `internal/ha/node.go`: the gateway is asked again after a fence that failed (the answer was from before the fence, and the wait is longer now).
- `docs/CONFIG.md`: the longer wait, and that the role can show as unknown while a fence runs (believed for 20 seconds; nothing takes "unknown" for the standby).

## Testing Needed
- `go test ./internal/ha`; `go test -tags integration -run TestRealRedfish -v ./internal/ha`.
- With `on_fence_failure: promote`, a peer whose controller answers but which never goes off is now waited for up to 45 seconds instead of about 10 before the standby takes over.
- The emulator picks a delay of 1 to 11 seconds, so it does not prove the longer wait each time: `fence_slow_test.go` does, by the count of the reads.
- Not tested: the BMC of a real server (iDRAC, iLO).
- Not changed: a failed fence is still not tried again for the same loss of the peer.
