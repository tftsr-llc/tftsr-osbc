# OCSP for pinned peer certificates of TLS trunks

## Description

Revocation of a trunk's certificate was checked only by lists (CRL). The owner asked for OCSP too, under the same rules: the responder is the address in the configuration (never one a certificate names), answers are refreshed every 6 hours, an answer that has ended refuses the peer while one is kept (fail closed), and with no answer ever kept the peer is let through and a major alarm says so (fail open). The owner chose to pin the certificates in the configuration: OCSP asks about one certificate, so the SBC must be told which.

## Acceptance Criteria

- A TLS context takes `ocsp_url` and `ocsp_cert_files` (together, with a `ca_file`; at most 16 certificate files in `/etc/osbc/tls`, never a key or the CA file); the SIP listener's, MSRP relay's and SIPREC's contexts refuse them.
- The fetcher (the unprivileged `osbc-crl` user, the only part with network access) posts a request for each pinned certificate to the configured responder only, follows no redirect, limits sizes and types, and keeps an answer only when it verifies (signed by the certificate's issuer or a delegated responder of it, about this certificate, current, with a life of at most 10 days).
- The installer (root, no network) checks every staged answer again against root's own copy of the sources, so nothing the fetcher left is believed as it is, and makes the signalling service's table `ocspbad` hold exactly the refused certificates (set first, delete after).
- The trunk's certificate gate refuses a connection whose certificate is in the table, in the probe and in the reply to a call; a certificate that is not listed is not affected.
- `tls.ocsp.revoked`, `.expired`, `.stale`, `.missing`, `.fetch.failing` and `.status.unknown` alarms.

## Work Implemented

- `internal/ocsp`: request, answer checks, the states, `Refresh`, `Plan`, `Reconcile`, bounded strict file reading.
- `osbc-crl fetch|install` do OCSP as well (same user, units, timers and paths; new directories for sources and staging); `osbc-apply` writes the sources (the authorities and the first certificate of each pinned file).
- Render: the `ocspbad` table and the check in `route[TLSNAME]` for the trunks of an OCSP context.
- `internal/api` alarms, `internal/alarm` catalogue, ALARMS.md, CONFIG.md, configdoc golden.

## Testing Needed

- Unit: `internal/ocsp`, `cmd/osbc-crl`, `cmd/osbc-apply`, `internal/api`, `internal/config`, `internal/render`, `internal/configdoc`.
- Live (Kamailio in the image): a trunk whose certificate is in the table is refused by the probe and the call and is called again when the entry is removed (`TestARevokedTrunkCertificateInTheTableIsRefused`, `TestAnEntryForAnotherCertificateRefusesNothing`).
- Security review (a separate engineer) found and fixed: the table key (the signalling service reads the serial as a decimal number), a key variable that clobbered a flag of the reply route, an answer signed by a certificate that may not answer (the certificate asked about, or one without the OCSP signing usage), replay of older answers and a revoked answer replaced by a good one (root keeps what it has seen), a revoked answer without an end thrown away, OCSP waiting on the lists, a context dropping out silently when a file cannot be read, and one slow responder starving the others.
- Not yet tested: a real OCSP responder over the network (the unit tests use a local one), the units under systemd on the lab pair, and a serial with a leading-zero hex digit (the key is decimal on both sides).
- Known limits: the table is empty after a restart of the signalling service until the installer has run (it is started when the service starts, and its timer runs it every 5 minutes if that start came too early), so a revoked peer can connect in that gap; a connection that is up when its certificate is revoked stays until it closes; the SIP listener's client certificates are not checked by OCSP; the pinned files are not the only certificates a peer may show (see CONFIG.md).
