# Ticket summary: NENA i3 logging, slice 1 (configuration, validation, license gate)

## Description
First slice of NENA i3 logging ([docs/I3-LOGGING.md](docs/I3-LOGGING.md)): the `i3_logging` configuration section, strict validation and the license gate. No
service, no network code, nothing is logged.

## Acceptance Criteria
- A configuration without `i3_logging` renders byte for byte as before.
- Bad values are refused by validation, without repeating a URL or a path (it may hold a password): server addresses (https only unless `insecure_http`, no
  credentials, query or fragment, no loopback, link-local or metadata address), `element_id` (FQDN), `agency_id`, `signing`, and the spool and age bounds.
- Fewer than two servers are refused unless `single_server_ok` is set.
- Without the `nena` and `lost` features a configuration with the section is refused as not licensed.
- With them it is refused as "not implemented yet" (render, candidate, import; 501 `not_implemented`): never silently ignored, never stored.
- The section survives export and import, and is part of the shared configuration of an HA pair.
- A `lost` section that fetches locations by reference needs `i3_logging` (hook in place, switched off until that feature exists).

## Work Implemented
- `internal/config/i3log.go`: the section, bounds, allow-lists, validation and the cross-rule hook.
- `internal/config/shared.go`, `internal/configdoc`: shared part, export section `i3_logging`, golden document updated, previous one kept as a fixture.
- `internal/render/kamailio.go`: license gate and `ErrNotImplemented`. `internal/cfgstore/store.go`: refused as a candidate. The API's existing mapping answers 501.
- The OpenAPI schema is built from the configuration types and needs no change.
- Docs: `docs/CONFIG.md`, `docs/I3-LOGGING.md`, roadmap.

An export made by this build lists an `i3_logging` section, so an older build refuses the document as having an unknown section.

## Testing Needed
- `make lint`, `go test ./...`, `go vet -tags integration ./...`
- The integration suite (not run for this slice).
- On a licensed host: offer a configuration with `i3_logging` as candidate and as import, and check both are refused with 501 and nothing is stored.
