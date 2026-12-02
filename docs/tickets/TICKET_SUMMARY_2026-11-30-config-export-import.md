# OSBC: configuration export and import

## Description
A configuration could not be backed up, moved to another SBC, cloned for a lab or carried across an upgrade except by copying the raw document by hand. This adds a versioned exchange document and the API routes and CLI commands to export and import it, on top of the existing candidate, commit-confirm and rollback.

## Acceptance Criteria
- A versioned document (`format`, `version`, `exported_at`, `sections`, `host_bound`, `config`) of the whole configuration or chosen sections; the same configuration and time give the same bytes.
- Export then import gives an equal configuration that renders byte-identical files (tested on a configuration that uses every section, with all features licensed); a golden document made from it must keep importing; a document of a newer version is refused with a request to upgrade.
- A hostile document (unknown or repeated key, wrong type, a section it does not know, too large, nested too deeply, path-like or invalid values) is refused and changes nothing; the base configuration is never modified.
- A plain export holds no secret; a test fails when a field that could hold one is added to the configuration without a decision.
- The host-bound sections (`listen`, `rtpengine`) are left alone unless asked and reported as skipped.
- Import only loads the candidate (never commits); a dry run shows the diff against the running configuration (the API offers it, the interactive CLI always does it first); the base is read and the result written under one lock; it needs the candidate's revision, needs `config.edit` and is audited without the document. A document that takes nothing, or names a section it does not carry, is refused; sections it empties are reported.
- Export is an audit record (who, source, sections). One 2 MiB document limit is shared by the API route, the CLI and the library.
- CLI: `config export FILE|- [running|candidate] [SECTIONS]` writes a new 0600 file (never overwrites, the file itself is never a link, no partial file); `config import FILE [dry-run] [host-bound]` reads only a regular file that is not a link and is size-bounded, asks at a terminal, must be typed in full.

## Work Implemented
`internal/configdoc` (envelope, `Build`/`Export`, `Decode` then `Merge` (or `Import`), migrations, golden document made from a configuration that sets every field), `cfgstore.Store.Import` (base read, merge and store under one lock, released by a defer, diff made after the lock), `GET /v1/config/export` (audited, in a budget of its own) and `POST /v1/config/import` (`internal/api`, a `Route.MaxBody` for the import), a free-form schema for a raw JSON value in the OpenAPI document, `config export` and `config import` in `osbc-cli`, `docs/API.md`, `docs/CLI.md`, `docs/CONFIG.md`, `docs/ROADMAP.md`.

## Testing Needed
`make test lint` and `make integration`. Not done: the passphrase-encrypted secrets bundle (no secret is in the configuration today), GUI, and the use of an export by the in-place upgrade and HA sync.
