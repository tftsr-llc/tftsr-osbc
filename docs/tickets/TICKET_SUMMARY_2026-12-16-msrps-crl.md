# MSRPS: revocation lists

## Description
MSRPS verified each peer's chain and address but not revocation, and refused `crl_urls` on its TLS contexts.

## Acceptance Criteria
- A context of MSRPS may have `crl_urls`; the lists are fetched, checked and alarmed by the existing service.
- A revoked certificate is refused on a connection the relay takes and on one it makes, per leg.
- A new list counts without an apply or a relay restart.
- Without a current list the peer is not checked and a major alarm says so (the rule of the SIP side).
- A relay context's list is no reason to render or load the signalling profile again.

## Work Implemented
- `internal/crl`: `ListFile` (reads a kept list file again when replaced); `Source.Live` for contexts that no profile names.
- `internal/msrp`: `LegSpec.Revoked`, `ControlOptions.CallerRevoked`/`TrunkRevoked`, `ServiceAuthority.CRL`.
- `internal/config`, `internal/render`, `cmd/osbc-apply`, `cmd/osbc-crl`, `cmd/osbc-msrp`, `internal/api` wired up.
- `/var/lib/osbc-crl` is now mode 0751 so the relay's user can open a list by name; the installer's `sources.json` in it is 0600.
- Security review: every verified chain is checked, not one clean chain; a failed read is not repeated at each handshake and is logged; parsed entries are dropped.

## Testing Needed
- Unit and live suite.
- Follow-up: the relay's own alarm when its view of a list differs from the installer's (with the MSRP alarms).
- On the lab pair: revoke a test peer's certificate and confirm the next connection is refused.
