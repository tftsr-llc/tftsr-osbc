# Load generator: batched audio and SRTP

## Description
The target is 10,000 concurrent calls with audio, with the generator and the SBC on one physical host, where the generator cost as much CPU as the SBC. All calls are to be assumed SRTP, and the generator sent plain RTP only.

## Acceptance Criteria
- The generator uses substantially less CPU per packet, with loss, one-way audio, duplicate and schedule accounting as honest as before; Linux only, with the old path as the fallback.
- An option for SRTP with SDES keys on the caller leg and the far-end leg, checked on receipt, authentication failures counted apart from loss, no allocations a packet.
- The SBC configuration that makes the relay decrypt and encrypt on both legs is documented.

## Work Implemented
- `test/loadgen`: batched audio (`-io`), raw sockets with `sendmmsg` out, packet sockets with `recvmmsg` in; needs `CAP_NET_RAW`. Standard library only: no new dependency.
- `test/loadgen`: SRTP (`-srtp caller|both`, `-srtp-trunk-suite`), checked against the RFC 3711 and libsrtp known answers.
- Found: RTPEngine forwards SRTP without decrypting when both legs use the same suite (read in the mr26.3.1.5 source). A different suite on the far leg avoids that.
- `docs/LOADTEST.md`; `internal/render/loadgen_integration_test.go`.
- Fixed a CI failure (one batched send refused). Cause, reproduced in a container with a NAT table: both ends of a stream send their first packet at once and connection tracking drops one with `EPERM`. Such sends are now tried once more; send errors and retries are reported by system error.
- Default batched sender count raised to one per 500 calls, 2 to 16 (lab: 3 senders fell behind at 6000 calls, 12 to 16 did not).
- Fixed a second CI failure (one packet lost, no send error): the test relay swallowed the same `EPERM` on its first packet. It now retries and fails the test on any send it cannot make.
- Fixed in the tool: closing a stream on the socket path could count audio that had already arrived as lost, if its reader ran more than 20 ms late (Linux and macOS).
- CPU on a 6-vCPU arm64 VM, loopback, 7000 calls: 2.6 to 3.0 us a packet batched against 4.6 to 5.3 us before. The lab host was not touched.

## Testing Needed
- **Not run:** `go test -tags integration -run '^TestLoadGenerator' ./internal/render` (five tests against the real Kamailio and RTPEngine). The SRTP key behaviour is unconfirmed until they pass.
- CI on PR 157 must pass with the fix. The new default sender count has not been run in the lab.
- Security review: nothing critical or high; three accounting and hang findings and one hardening fixed. Open: the tool keeps `CAP_NET_RAW`/`CAP_NET_ADMIN` for the whole run (documented).
- At 10,000 calls the SBC relay (10,240 calls on one media address) allows under 48 new calls a second.
- Lab: `-io socket` against `-io batch` on the generator host at the same load; then ramp toward 10,000 calls.
- Not built: SRTP on the far leg only (`media_security: required`), which needs SIP over TLS in the generator.
