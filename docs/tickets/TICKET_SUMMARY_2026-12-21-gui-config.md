# The web interface, slice 2: configuration (M3)

## Description
Operators need to read and change the configuration from the web interface: edit a candidate, see what a commit would change, commit with an automatic go-back, roll back, export and import.

## Acceptance Criteria
- A form for the whole configuration made from the service's own types (never behind them), with a JSON view.
- Save the candidate with its revision; review the diff; commit with an optional confirmation window and a warning that calls are dropped; confirm a waiting commit from any tab; roll back with the same warning.
- Export the running configuration or the candidate; import goes into the candidate only, with a dry run first.
- Buttons follow the permissions config.read, config.edit and config.commit.

## Work Implemented
- `config.Schema` (reflection, tested against a document with every field set), `GET /v1/config/schema`, `internal/gui` config.js and dom.js, the editor logic in lib.js with node tests, theme additions, `docs/GUI.md`.

## Testing Needed
- Unit tests (included). In a browser against the real service on the lab pair: edit, save, commit with a confirmation window, let one expire, roll back, export, import with a dry run.
