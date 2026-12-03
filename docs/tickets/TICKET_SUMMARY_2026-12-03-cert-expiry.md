# Certificate expiry alarms

## Description

A TLS certificate or CA file that ends silently stops TLS trunks and the TLS listener. `osbc-sigstatus` reads the end dates of every certificate the generated `tls.cfg` names and the management service raises alarms before and when one ends.

## Acceptance Criteria

- `tls.cert.expiring` (major) 30 days or less before the end, `tls.cert.expired` (critical) at the end, `tls.cert.unreadable` (major) for a named file that cannot be read or holds no certificate; one alarm for each certificate, with the file as its key, ended by the renewal of the file.
- Only files under the certificate directory are opened, only certificate blocks are parsed (a private key beside them is skipped), a file once.
- A configuration with no TLS raises nothing and ends nothing.

## Work Implemented

- `internal/sigstatus/certs.go`: `ReadCerts`, `CertInfo`; the status carries `certs` and `certs_known`.
- `internal/api/alarmsig.go`, `internal/alarm/alarm.go`, `docs/ALARMS.md`: the three alarms.
- A render test that the watcher finds the files in the `tls.cfg` the renderer writes.

## Testing Needed

- `go test -race ./...`, `make lint`.
- On an SBC with a certificate that ends in 20 days: `tls.cert.expiring` within a minute, and it ends after the file is replaced.
