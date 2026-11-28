# OSBC: source ACL, config deployment tool, image checks, unprivileged service

## Description

The M1 baseline SBC could relay calls but trusted every source, had no way to put a rendered configuration on a host, and
would only discover a missing runtime tool, or a service user able to rewrite its own configuration, on a live SBC. This
ticket covers four merged changes and one in review:

1. Deny-by-default source ACL with per-source and global INVITE limits, bans, and a DNS-resolved trusted host list (PR 5).
2. `osbc-render`: strict config parse and all-or-nothing install of the generated Kamailio files (PR 6).
3. The image build fails when a program the generated resolver script needs is missing (PR 7).
4. The service runs unprivileged and cannot rewrite its configuration, proven end to end in the image (this branch).

## Acceptance Criteria

- Only trunks and `security.allowed_sources` (IP, CIDR of any width, FQDN) may send initial INVITEs; everyone else gets 403; with nothing configured every initial INVITE is refused.
- Trusted sources are never banned; over-limit INVITEs get 503 with Retry-After; unknown sources are banned briefly; log lines an outsider can trigger are rate limited.
- `osbc-render -config FILE|- -root DIR` refuses unknown fields, duplicate keys (any spelling `encoding/json` folds together), null documents, deep nesting and inputs over 1 MiB, and writes nothing for an invalid configuration.
- The install is all or nothing with rollback, never writes through a symlink, refuses symlinked, foreign-owned or group/other-writable directories, and never overwrites a backup an earlier run kept.
- The image build fails if a tool `osbc-dns.sh` runs (or a GNU option it relies on) is missing; tests keep the tool list equal to the script.
- On the image, `osbc-render` installs as root, every Kamailio process runs as the `kamailio` user, the resolver script works as that user, and that user cannot write `/etc/kamailio`.

## Work Implemented

- `internal/config` (`security`, limits, `Parse`), `internal/render` (route FLOOD/COUNT/BAN, `osbc-dns.sh`, `kamailio.sysconfig`, `DNSScriptTools`), `internal/deploy`, `cmd/osbc-render`.
- `packaging/sbc/Containerfile` and `osbc-hardening.conf`: tool and GNU option checks; root-owned `/etc/kamailio`; a systemd drop-in that removes the unit's CAP_CHOWN and makes the file system read-only for the service.
- Docs: README, `docs/CONFIG.md`, `docs/ROADMAP.md`.
- Security review: seven rounds on the ACL, four on `osbc-render`, two on the tool check, and two on the deployment (round 1 found that the packaged unit's CAP_CHOWN defeated the root-owned directory; fixed with a drop-in, a test that starts Kamailio with the unit's real capabilities, and a test that boots real systemd; round 2 verified it under systemd and found only the template unit, now covered). All findings fixed with tests first.

## Testing Needed

- `make test lint` (unit tests, race detector, golangci-lint with and without the integration tag).
- `make integration` or `go test -count=1 -timeout 90m -tags integration ./...` (about 23 minutes; needs Docker and `make sbc-image`).
- On a real VM: install the rendered files with `osbc-render -root /`, `kamailio -c`, start the packaged unit, send an INVITE from an allowed and a disallowed address, and check the resolver script's addresses with `kamcmd htable.dump dnstrusted`.
- On the SBC VM (the image-level test already boots systemd): a real INVITE through the sandboxed service with media (`ProtectSystem=strict`, `PrivateTmp`).
- Not covered yet: a real RTP call through the SBC with callgen, IPv6 at run time, SELinux enforcing (labels of the installed files).
