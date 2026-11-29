# OSBC: the management service as a hardened systemd service in the image

## Description
`osbc-api` could only be started by hand. The image now ships the tools, a systemd unit with a sandbox, the directories with their
modes, and makes the audit signing key on the first start.

## Acceptance Criteria
- The image contains `osbc-api`, `osbc-audit`, `osbc-render` (static, built from this repository), `osbc-api.service` and the tmpfiles file.
- The unit starts only with `/etc/osbc/osbc-api.conf`, and does not restart on a usage error.
- State directories are 0700 root, the key 0600; the sandbox (ProtectSystem=strict with three writable paths, ProtectHome, PrivateTmp, PrivateDevices, NoNewPrivileges, kernel protections, MemoryDenyWriteExecute, restricted address families) does not stop a commit.
- Proven under systemd as PID 1: TLS answer, private state, key kept over a restart, a commit that checks and restarts Kamailio, a verifying audit log.

## Work Implemented
`packaging/sbc/osbc-api.service`, `packaging/sbc/osbc-tmpfiles.conf`, a Go build stage and the installs in `packaging/sbc/Containerfile`, `cmd/osbc-api/integration_test.go`, `docs/OPERATIONS.md`, `docs/ROADMAP.md`.

## Testing Needed
`make sbc-image`, then `go test -tags integration ./cmd/osbc-api`; on a real SBC follow docs/OPERATIONS.md. Still open: the installer that writes the configuration file and the first administrator (ISO work), the unprivileged API with a root helper.
