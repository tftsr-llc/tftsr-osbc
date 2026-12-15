# Classification rules

## Description
Who may send the SBC an initial request was decided by address alone (trunks and `security.allowed_sources`). Operators need to refuse an address inside an allowed range, limit a
source to a transport or listener, and admit a peer by the name in its client certificate (docs/AUDIOCODES-GAP-ANALYSIS.md, section 1).

## Acceptance Criteria
- Ordered rules with allow or reject, matching source, transport, listen address and verified certificate name; the first match decides.
- With no match the trunks and allowed list decide; unknown sources are still refused.
- Rules that can never be reached are refused, as are reject rules that cut a trunk off.
- A configuration without rules renders byte-identical to before.
- The rules travel with export/import and HA replication.

## Work Implemented
- `internal/config/classification.go`: model, validation, compilation into the call-processing model.
- `internal/render/classification.go`: tests at the top of `route[SRC_TRUSTED]`; `route[CLASSPEER]` and `route[CLASSPEERIP]` read the verified certificate.
- `classification` section in the configuration document and in the shared part of an HA pair.
- Docs: `docs/CONFIG.md`.
- Fix of an older fault found in review: an IPv6 `/32` range was written into the script as its first address alone (allowed sources and emergency-eligible ranges admitted less than configured).
- Tests: validation, render, live (address, transport, listener, reject over allowed list, certificate by DNS name and common name, wrong and missing certificate) with a mutation check.

## Testing Needed
- Full integration suite on the build host.
- Not covered live: `tls_peer_name` with an IP address, and a rule over IPv6.
