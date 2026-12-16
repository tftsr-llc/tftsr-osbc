# MSRPS: TLS on both legs of an MSRP session

## Description
The MSRP relay carried plain MSRP only. A secure stream (`TCP/TLS/MSRP`, `msrps://`) was refused. This adds MSRPS with each side verified by an authority of
its own.

## Acceptance Criteria
- A secure offer to a trunk set for it crosses the SBC, with TLS on both legs and a text each way.
- Each side must present a certificate that chains to its own authority and names its address; the other side's authority is not accepted.
- Plain and secure are never converted into each other.
- The sidecar gets only its own certificate and key and the public authority certificates.
- A configuration that would be silently ignored (revocation lists, client policy, shared contexts) is refused.

## Work Implemented
- Relay: TLS listener and TLS dial, per-leg verification, `refused_tls` counter; SDP and call interface for secure streams.
- Sidecar configuration and program: secure port, certificate and key files, authorities.
- Configuration: `msrp.tls_context`, `msrp.tls_port`, `trunks[].msrp_tls_context`.
- Renderer (sidecar file, firewall port, script header), apply (file copies and authorities), install table.
- Tests: unit and TLS tests, mutation check of the certificate verification, live calls through Kamailio and the relay.

## Testing Needed
- Full VM suite on the pull request.
- On the lab pair: an apply with MSRPS, the socket unit's listeners, the firewall port and the file permissions.
- Not built: revocation lists for MSRPS.
