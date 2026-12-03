# IPv6 listener live test

## Description

The IPv6 listener was only checked by Kamailio's syntax check. A live test now starts the real signalling service with an IPv4 and an IPv6 listener and sends a request to the IPv6 one.

## Acceptance Criteria

- The service reports sockets in both families, UDP and TCP, including `::1`, and answers a SIP request sent from an IPv6 socket to `[::1]:5060`.
- The probe can fail: the same configuration with the `::1` listen lines taken out of the rendered file gets no answer.

## Work Implemented

- `internal/render/ipv6_integration_test.go` (two tests, one probe helper using one datagram from a Python IPv6 socket in the image).

## Testing Needed

- `make integration`. A call over IPv6 and the IPv6 media realm are still not live-tested (the call probe is IPv4 only).

## Security review

No security findings. Fixed: the sockets are checked one by one (family, protocol, address: the IPv6 UDP and TCP sockets, and the IPv4 ones still there); the mutation is the same configuration with only the `::1` listen lines removed; the answer must carry the request's Call-ID. Noted: the probe uses `python3` in the test image (it is there as a dependency of something else; do not add it to the image for this); the answer relies on the service refusing, not dropping, an untrusted source, so a policy that drops it would fail this test with "no answer".
