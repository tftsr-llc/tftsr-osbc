# SIPREC: recording servers over TCP and TLS

## Description
The recording client could reach recording servers over UDP only, so the metadata of a recording (caller, callee, identifiers) and the media address went in clear to a server nobody verified.

## Acceptance Criteria
- `siprec.transport` is `udp` (default), `tcp` or `tls`; `tls` needs `tls_context` naming a context with a `ca_file`.
- Over TLS the server certificate is verified against that authority only (never the system's) and the name or address the server is listed by; TLS 1.2 or later; nothing of the call is sent before the handshake succeeds.
- The SBC's certificate (if the context has one) is presented to a server that asks.
- A message from the server is bounded (head, line, body) and framed by Content-Length; a server BYE or a dropped connection ends the recording and stops the media copy.
- The service reads its own copies of the files (group-readable by it alone), and `osbc-siprec check` refuses a configuration whose files cannot be read.

## Work Implemented
- `internal/siprec/stream.go`: `StreamDialer`, `TLSConfig`, `NewDialer`; `cmd/osbc-siprec` uses it.
- `internal/config/siprec.go`: `transport`, `tls_context` and their checks.
- `internal/render/siprec.go`, `internal/cfgstore/system.go`, `internal/deploy/deploy.go`: the service's own copies of the TLS files.
- Docs: CONFIG.md, SIPREC.md.

## Testing Needed
- Unit tests added (TCP, TLS, wrong authority, wrong name, client certificate, framing, huge body, media elsewhere, server BYE, dropped connection, config, render, copies, permissions).
- Lab: a real recording server over TLS; a revoked or expired server certificate.
