# System limits for thousands of calls

## Description
Kernel and service defaults are far below 6000 concurrent calls: small socket buffers and input queue, a connection-tracking table that media flows can fill, an open-file limit of 1024 for Kamailio against 4096 TCP connections.

## Acceptance Criteria
- The image sets the socket buffer ceilings, the input queue and the connection table, with the tracking module loaded first.
- Kamailio may open 65536 files and raises its UDP receive buffer to 16 MB.

## Work Implemented
- `sysctl-osbc.conf`: rmem_max, wmem_max 25 MB; netdev_max_backlog 10000; nf_conntrack_max 524288.
- `modules-osbc.conf` (nf_conntrack) installed in `modules-load.d`.
- `LimitNOFILE=65536` in the Kamailio drop-ins; `maxbuffer=16777216`.

## Testing Needed
- On a booted SBC (not testable in a container): `sysctl net.netfilter.nf_conntrack_max net.core.rmem_max` and `grep files /proc/$(pidof -s kamailio)/limits`.
- Also there: `systemctl status systemd-modules-load systemd-sysctl`, and `ss -uamn` for the receive buffer of the SIP socket.
- Load test to confirm the values.

## Security review
No blocking defect. For the load test: the 1024-file limit also held connections below the configured 4096 TCP and 2048 TLS, so idle TLS connections can now take much more shared memory (measure per connection); watch signalling delay under a flood with the deeper UDP queue (4 to 8 MB if it shows); `nf_conntrack_buckets` is left at its default.
