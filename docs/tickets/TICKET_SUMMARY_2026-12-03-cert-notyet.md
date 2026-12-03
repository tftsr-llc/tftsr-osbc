# Certificate not yet valid alarm

## Description

A renewed certificate installed before its start date (or on a host whose clock is behind) is refused by peers, while the expiry alarm of the certificate it replaced has already ended: the renewal looks done and is not.

## Acceptance Criteria

- `tls.cert.notyet` (major) for a certificate of the SBC's own whose start date is ahead; it ends when the date comes.
- A CA file is judged by the roots valid now (`notyet` when none is valid yet; a later root does not hide an ending one); a status without start dates (an older helper) says nothing; a start less than two minutes ahead is nothing.

## Work Implemented

- `internal/sigstatus/certs.go` publishes `not_before`; `internal/api/alarmsig.go`, the catalogue, `docs/ALARMS.md`.
- Tests through the real alarm engine.

## Testing Needed

- `go test -race ./...`, `make lint`; on an SBC, install a certificate that starts tomorrow: the alarm within a minute.

## Security review

Fixed: the dates are judged in order (an error, a missing fingerprint or end, then ended, then not yet, then ending: an inverted certificate is expired, not "valid from"); CA bundles use the roots valid now; a two-minute grace for issuer clocks; a certificate with no name is named by its fingerprint; the wording says "by this host's clock". Documented: a host clock that is ahead is not covered here; `notyet` becomes `expiring` for a short-lived certificate when it starts.
