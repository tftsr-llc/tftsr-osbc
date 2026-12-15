# MSRP relay: the configuration section and the licence gate

## Description

The MSRP relay (internal/msrp, cmd/osbc-msrp) needs a place in the configuration before the signalling service and the packaging can use it: an `msrp`
section and a per-trunk flag, validated, carried in the pair's shared part, exported and imported, and gated by the `nena` licence feature.

## Acceptance Criteria

- The section and `trunks[].msrp` are validated: loopback control address with a port, relay port 1024-65535 and not a SIP or control port, bounded sessions and message size, a list of distinct lower-case media types without parameters or wildcards, the emergency class required, a trunk flag refused without the section.
- Without the `nena` feature the configuration is refused with `ErrNotLicensed` and no files.
- The section travels in the shared part of a pair and in an export, an older export still imports, and clearing the section is reported.

## Work Implemented

- `internal/config/msrp.go` and its tests, the field in `Config`, `Shared` and `Trunk`, the licence check in `KamailioFor`, `configdoc` (sections, golden document, an older golden copy), CLI completion, `docs/CONFIG.md`.

## Testing Needed

- `go test ./...`; the sidecar's configuration file, the unit and the image entries come with the next slice.
