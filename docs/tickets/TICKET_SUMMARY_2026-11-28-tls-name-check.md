# OSBC: TLS trunks check that the server certificate names the trunk

## Description

Kamailio 6.1.5 verifies that a TLS trunk's certificate chains to the context's CA file, but it does not compare the name in
the certificate with the trunk's, and its `tls:connection-out` event route does not run on this path. A certificate that the
named CA issued for another name was accepted, and the INVITE (caller number, location, media addresses) was sent to it. The
earlier TLS work documented this as an open gap and required one CA file per peer. This ticket closes it in the generated
Kamailio script.

## Acceptance Criteria

- Every TLS trunk is probed with an OPTIONS (every 2 s while it does not pass, every 10 s once it does) over a connection set up
  like a call's (same client profile, same SNI). The answer's route reads `$tls_peer_verified` and the certificate's names.
- A trunk is callable for 30 s after a probe that saw a verified certificate naming it: a DNS SAN equal to the trunk's name
  (`tls_server_name`, else `host`) or to the single-label wildcard that replaces its first label; the common name only when the
  certificate has no DNS SAN; an IP trunk is matched on IP SANs. Case is ignored. A wildcard does not cover a deeper name.
- A call to a trunk that is not listed is refused with a 503 before anything is sent to it.
- The answer to a call's first INVITE is checked again; a mismatch ends the trunk's listing and the answer's media is refused.
- The per-peer CA file rule stays (the probe does not bind the INVITE to the connection that passed it); `tls_connection_match_domain=1` stops a connection being reused across profiles.
- Mutation tests show the gate and the answer check are what stop the call.

## Work Implemented

- `internal/render/tls_probe.go` (new): the probe route, `event_route[uac:reply]`, `route[TLSNAME]`, `route[TLSREPLY]`, the gate
  statement, the expected names (`certNames`). `internal/render/kamailio.go`: `uac` module (no From rewriting), the `rtimer`
  timer, the tables `tlsok`, `tlsprobed`, `tlsflight`, the hook in the reply route, the gate in the route to a TLS trunk.
- Security review fixes: answers matched by `$uac_req(evparam)` (not the peer's Call-ID), IP trunks probed first, an IP `tls_server_name` matched on IP SANs, an answer over a non-TLS transport counts as a mismatch, 64 SAN entries read.
- `test/siprobe/tls.go`, `main.go`: the played trunk answers the OPTIONS and waits for it before the call (`trunkSrv`); a wildcard
  certificate scenario.
- Tests: unit tests for the rendering and the expected names; live tests for the wrong-name trunk (503, no INVITE), the wildcard,
  the wildcard depth, the IP trunk, the mutation tests (gate cut, reply check cut); the skipped acceptance test is now active.
- Docs: `docs/CONFIG.md` (TLS), `docs/ROADMAP.md`.

## Testing Needed

- `make test lint` and `go test -count=1 -timeout 90m -tags integration ./...` (about 27 minutes; needs Docker and `make sbc-image`).
- On a real VM with real certificates: a carrier whose certificate has the trunk's name in a SAN, a wildcard carrier, an IP trunk,
  and a carrier that does not answer OPTIONS (it will not be called; decide whether a waiver option is needed).
- Open items (`docs/ROADMAP.md`): a refused first answer leaves a media-less call up; the first seconds after a start refuse calls
  to TLS trunks; no alarm or status field for a name mismatch; no CRL/OCSP or expiry probing.
