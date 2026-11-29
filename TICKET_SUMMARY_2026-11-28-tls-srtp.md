# OSBC: TLS signalling (listener, trunks, mutual TLS) and SRTP toward a trunk

## Description

The SBC could not speak TLS: the renderer refused any TLS listener or trunk, and the free tier's headline feature ("core + TLS")
did not exist. This ticket covers the TLS track: the configuration model, the Kamailio rendering with the image changes it needs,
and per-trunk SRTP with SDES keys. It was built by running real handshakes and real calls against the image, which found several
behaviours of Kamailio 6.1.5 and RTPEngine that the configuration check and the happy path hide.

Merged: the TLS configuration model (PR 6), a test fixture fix that kept the public mirror from publishing (PR 7), the TLS renderer
(PR 8), a CI step that names failed tests (PR 9), and SRTP toward a trunk (PR 10).

## Acceptance Criteria

- `tls_contexts[]`, `listen.tls_port`/`tls_context` and trunk `tls_context`/`tls_server_name` validate strictly: certificate, key and CA are paths
  directly in `/etc/osbc/tls` with the right extension (`.key` only for the private key); key material and unknown fields are refused; no error
  repeats its input; names compare without case; `.invalid` is reserved; a TLS trunk needs the TLS listener and a context with a CA file; trunks
  of different peers may not share a CA file.
- The renderer produces `listen=tls`, `enable_tls=1`, the TLS module block and `tls.cfg` (a server profile for the listener, fail-closed
  fallbacks, one client profile per trunk name or per IP trunk), and the route selects the trunk's profile and SNI per call (no SNI for an IP).
  Defaults: TLS 1.2 minimum (1.3 selectable); client certificates off, `optional` or `required`.
- Live: mutual TLS is enforced (no certificate, an untrusted certificate and TLS 1.1 are refused); the minimum version comes from the
  configuration; a call reaches a TLS trunk with the SBC's client certificate and the configured SNI; a trunk with an untrusted certificate
  is refused; idle TLS clients are held by the per-source connection limit.
- `media_security`: left out leaves the offer alone; `off` is plain RTP toward the trunk; `required` is SRTP/SDES (TLS trunks only), the trunk is
  offered exactly one suite, and an answer or a trunk re-INVITE that is not SRTP with that suite (plain, no key, unencrypted parameters, another
  suite, a decoy stream) gets no media or a 488, while a trunk's SRTP session refresh is relayed.
- Failed CI runs name the failed tests in annotations (no login needed); the annotating script cannot be used to inject workflow commands.

## Work Implemented

- `internal/config/tls.go`, `config.go`: the model and validation (`Trunk.TLSName`, `MediaSecurity`).
- `internal/render/tls.go`, `kamailio.go`, `egress_script.go`: `tls.cfg`, listener and module block, per-trunk selection, `mediaFlags`, the
  `osbc_srtp` line-by-line check on answers and on a trunk's own offers; `internal/deploy`: `tls.cfg` is an optional installed file.
- `packaging/kamailio/Containerfile`, `packaging/sbc/Containerfile`: `kamailio-tls` (pinned with Kamailio) and `/etc/osbc/tls` (0750 root:kamailio).
- Tests: unit tests for the model, the renderer and the deploy table; live tests with a throw-away PKI generated per test and probe scenarios
  (`test/siprobe/tls.go`); mutation tests that remove each check to show the probe sees the leak.
- CI: `scripts/ci-annotate-failures.sh` (tested against hostile logs), `pipefail` in the test command (guarded); `.gitleaksignore` for one false positive.
- Docs: `docs/CONFIG.md`, `docs/ROADMAP.md`, a pitfall note on Kamailio's TLS module in the Obsidian vault.
- Security review of every step; findings fixed include key-role separation, shared CA files, case-folded names, the `.invalid` zone, the
  `required` answer and trunk-offer checks, SDES parameters that switch protection off, and the annotation script's sanitising.

## Testing Needed

- `make test lint` and `go test -count=1 -timeout 90m -tags integration ./...` (about 27 minutes; needs Docker and `make sbc-image`).
- On a real VM with real certificates: a carrier TLS trunk with its own CA file; a PSAP client with mutual TLS; a carrier that insists on SRTP.
- Open items, each tracked in `docs/ROADMAP.md`: the certificate name is not compared with the trunk's (Kamailio does not, and the pre-send hook does
  not run); a refused `required` answer leaves a media-less call up instead of ending it; `optional` media security; SDES keys on the caller leg and
  in the stored answer; key-file permission and symlink checks at install; CRL/OCSP; certificate expiry alarms and reload; DTLS-SRTP.
