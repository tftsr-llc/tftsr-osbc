# A certificate that names the management address of a pair

## Description

A pair can have a management address (`ha.management_vip`) on which the active node answers. The certificate of the web interface and the API usually names only the node, so clients that verify names refuse the connection on that address. The operator had to work out the names by hand, and only a line in the journal said that one was missing.

## Acceptance Criteria

- An operator can make a signing request or a self-signed certificate that names the node and the management address without typing the addresses.
- An alarm says when the certificate in use does not name the management address, and ends when it does.
- The private key stays on its node with mode 0600, and is in no output, log or answer.
- On every node, an alarm says 30 days before that the certificate the service serves ends, and a critical one that it has ended.
- A certificate can be checked before the service is restarted with it.
- The web interface cannot change the management service's arguments, certificate or key.

## Work Implemented

- `internal/mgmtcert`: the names, the key file, the request and the self-signed certificate.
- `osbc-api cert request`, `cert self-signed` and `cert check` (`cmd/osbc-api/cert.go`), which read the running configuration beside the running service.
- The alarm `tls.cert.name` (minor), from the certificate the service has loaded and the running configuration.
- The alarms `tls.cert.web.expiring` (major) and `tls.cert.web.expired` (critical), from the certificate and chain the service has loaded (`internal/api/certalarm.go`).
- `docs/OPERATIONS.md`, `ALARMS.md`, `CONFIG.md`, `HA-REPLICATION.md`, `ROADMAP.md`.
- After the security review: `cert check` reads the files as the service does, refuses a damaged chain, a certificate that is not for a server and an installed file the service cannot read, and fails when the configuration was not read; a new key appears under its name only when it is whole.
- The file helper no longer writes or removes the files that decide how the management service starts: its arguments, its certificate and key, and any file its arguments name (`internal/filesweb/startfiles.go`). The API and the page say so before. A file that the channels file names cannot be removed.

## Testing Needed

- Done: unit tests of the names, the key file (a link, another owner, an open mode, not a key), the request, the certificate, the three commands and the alarms (the limits to the second, an intermediate that ends first, beside the signalling alarms, over a restart, and in the running service).
- Done: tests of the file helper (other letter case, links, files named by the arguments, arguments that cannot be read), the API and the page.
- Open: the commands as root on a node (the new key is given to the user `osbc`), and on a pair: the alarm on both nodes, a new certificate on each, the alarm gone, and a client that verifies the management address before and after a switchover.
