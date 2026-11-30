# OSBC: the host's license is read, verified and used when a configuration is made live

## Description
Commits always rendered for the free edition, so a configuration with a paid feature (the emergency class) could never go live, and the
status said nothing about the license. The SBC now verifies the host's license file against a vendor public key compiled into the binary and
renders with its entitlements.

## Acceptance Criteria
- The vendor key is embedded (`vendor.pub`, a development key in the repository, documented as to be replaced); the host ID is derived from the machine id and the DMI product uuid, hashed, never exposing either.
- `LoadFile` gives the free tier with no file and an error wrapping `ErrInvalid` with the free tier for a link, a directory, a file over the limit, another issuer, another host or a bad signature; grace and expiry follow `Evaluate`.
- The root helper reads the license at every apply: a paid feature without it is refused (402 `not_licensed`, also through the spool), with it the commit goes live; a refused license or a missing host id is the free tier with the reason in the journal; an expired license is a NOTICE line.
- `GET /v1/status` shows `license` (state, edition, sessions, dates, and a notice while expired).
- `osbc-license host-id|show` ship in the image; `osbc-license-sign` (development signer, not in the image) issues licenses from a seed that only its owner can read.
- Proven under systemd: free tier refused with 402, a license signed for the container's host ID accepted, the same commit then goes through and the status says active.

## Work Implemented
`internal/license` (`vendor.go`/`vendor.pub`, `host.go`: `HostID`, `LoadFile`, `StateFree`), `cmd/osbc-license`, `cmd/osbc-license-sign`, `cmd/osbc-apply` (entitlements at every apply), `internal/applyspool` (`NotLicensed` through the spool), `internal/api` (status license), `cmd/osbc-api` (`-license-file`), packaging (binary, `/etc/osbc-license`), docs (LICENSING, OPERATIONS, ROADMAP).

- Security review fixed: the host id read the DMI uuid never (sysfs reports a size of 4096) and the image carried one machine id for every SBC, so one host-bound license worked everywhere: files are read by what is read, not by st_size, an unreadable identity source is an error, the image's `/etc/machine-id` is empty (tested); the service cannot read the uuid, so a root publisher writes the license state for it (`osbc-license publish`, path and timer units; stale = unknown) and `host-id` needs root; the license file and its directory must be root's and not writable by others; `make release-check` fails while `vendor.pub` is the development key; the vendor key is checked at start; the test's token file is 0600.

## Testing Needed
`make sbc-image`, `go test -tags integration ./cmd/osbc-api` (the licensed half needs `~/.config/osbc/dev-license-signing.seed`; without it that half is skipped), the full live suite. Open before a release: replace `vendor.pub` with the production key; alarms and banners for expiry; clock-rollback defence; the session cap enforcement in the signalling path; the license server.
