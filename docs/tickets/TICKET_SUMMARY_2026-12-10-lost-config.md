# Ticket summary: LoST routing, slice 1 (configuration, validation, license gate)

## Description
First slice of LoST routing ([docs/LOST.md](docs/LOST.md)): the `lost` section and the per-trunk `lost_uris` and `emergency_request_uri`, strict validation and
the license gate. No sidecar, no network code, no routing.

## Acceptance Criteria
- A configuration without `lost` renders as before.
- Bad values are refused by validation, without repeating a server address or URI (it may hold a password).
- Without the `nena` and `lost` features a configuration with `lost` is refused as not licensed, as the emergency class is.
- With them it is refused as "not implemented yet": nothing is rendered, the running configuration stays.
- The section survives the exchange format and the split into the shared part of an HA pair.
- The configuration store never holds it (candidate and import refused, 501 `not_implemented`), so a downgrade cannot leave an unreadable store.

## Work Implemented
- `internal/config/lost.go`: the section, bounds, allow-lists and validation. `lost` needs the `emergency` section; the trunk fields need `lost`; an `https`
  server needs a `tls_context` with a `ca_file`.
- `internal/config/shared.go`: the section is part of what the active node of a pair gives the standby.
- `internal/render/kamailio.go`: license gate and `ErrNotImplemented`.
- `internal/cfgstore/store.go` refuses it as a candidate; `internal/api/configroutes.go` answers 501.
- `internal/configdoc`: `lost` is an exchange section (not host-bound); the golden document is updated and the previous one kept as a fixture.
- The management API's OpenAPI schema is built from the configuration types and needs no change.
- Docs: `docs/CONFIG.md`, `docs/LOST.md`, roadmap and parity matrix.

An export made by this build lists a `lost` section, so an older build refuses the document as having an unknown section.

## Testing Needed
- `make lint`, `go test ./...`, `go vet -tags integration ./...`
- The integration suite (not run for this slice).
- On a licensed host: offer a configuration with `lost` as candidate and import, and check that both are refused and nothing is stored.
