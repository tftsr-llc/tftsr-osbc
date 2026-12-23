# A certificate that names the management address of a pair

## Description

A pair can have a management address (`ha.management_vip`) on which the active node answers. The certificate of the web interface and the API usually names only the node, so clients that verify names refuse the connection on that address. The operator had to work out the names by hand, and only a line in the journal said that one was missing.

## Acceptance Criteria

- An operator can make a signing request or a self-signed certificate that names the node and the management address without typing the addresses.
- An alarm says when the certificate in use does not name the management address, and ends when it does.
- The private key stays on its node with mode 0600, and is in no output, log or answer.
- On every node, an alarm says 30 days before that the certificate the service serves ends, and a critical one that it has ended.
- A certificate can be checked before the service is restarted with it.
- A certificate and a key that the signalling service uses cannot be left not matching by a change or an upload, and a renewal under the same names still works.
- The web interface cannot change the management service's arguments, certificate or key.

## Work Implemented

- `internal/mgmtcert`: the names, the key file, the request and the self-signed certificate.
- `osbc-api cert request`, `cert self-signed` and `cert check` (`cmd/osbc-api/cert.go`), which read the running configuration beside the running service.
- The alarm `tls.cert.name` (minor), from the certificate the service has loaded and the running configuration.
- The alarms `tls.cert.web.expiring` (major) and `tls.cert.web.expired` (critical), from the certificate and chain the service has loaded (`internal/api/certalarm.go`).
- `docs/OPERATIONS.md`, `ALARMS.md`, `CONFIG.md`, `HA-REPLICATION.md`, `ROADMAP.md`.
- After the security review: `cert check` reads the files as the service does, refuses a damaged chain, a certificate that is not for a server and an installed file the service cannot read, and fails when the configuration was not read; a new key appears under its name only when it is whole.
- The file helper no longer writes or removes the files that decide how the management service starts: its arguments, its certificate and key, and any file its arguments name (`internal/filesweb/startfiles.go`). The API and the page say so before. A file that the channels file names cannot be removed.
- A certificate and key of the signalling service that do not match (`internal/tlspair`):
  - **What Kamailio 6.1.5 does** (measured in the `osbc-kamailio:dev` image with a rendered TLS listener): `kamailio -c` accepts the pair (exit 0), and also a missing key. `tls.reload` answers "500 - Error while fixing TLS configuration", and the listener goes on with the certificate it had. A start ends with exit status 255 ("key values mismatch"), so nothing listens, UDP and TCP included.
  - Nothing in the apply step refused such a pair. A commit would have restarted the service into it, and the way back is a restart too. The same held for a reload for a revocation list, which falls back when it is refused.
  - The apply step now compares every pair of the new profile after Kamailio's check and before any restart or reload, and undoes the change when one does not match or a file is missing.
  - The file helper keeps an uploaded file aside when it would leave a pair in use not matching, and puts the whole pair in place when the rest has come. The API and the page say that a file waits.
  - The alarm `tls.cert.pair` (critical) covers files that are copied onto the host by hand.
- `POST /v1/channels/restart` first loads the channels as the service does at its start (the files they name, the SNMP engine states, the name of the audit collector's channel) and answers 422, with nothing changed, when that fails.

## Testing Needed

- Done: unit tests of the names, the key file (a link, another owner, an open mode, not a key), the request, the certificate, the three commands and the alarms (the limits to the second, an intermediate that ends first, beside the signalling alarms, over a restart, and in the running service).
- Done: tests of the file helper (other letter case, links, files named by the arguments, arguments that cannot be read), the API and the page.
- Open: the commands as root on a node (the new key is given to the user `osbc`), and on a pair: the alarm on both nodes, a new certificate on each, the alarm gone, and a client that verifies the management address before and after a switchover.
