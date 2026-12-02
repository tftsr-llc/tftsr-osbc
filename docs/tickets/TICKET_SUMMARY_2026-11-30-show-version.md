# OSBC: show version and the AGPL section 13 source offer

## Description
The program is AGPL-3.0-only: users of a modified version over a network must be offered its source (section 13). Nothing in the product said where the source is.

## Acceptance Criteria
- One place defines the offer (`internal/buildinfo.SourceURL`), defaulting to the module's public repository (a test keeps it equal to the module path); a modified build overrides it at link time, and the image build takes `--build-arg OSBC_SOURCE_URL` and fails unless the built `osbc-api version` prints it (a misspelled `-X` is ignored by the linker).
- The offer reaches everybody without a login and whatever the role: `GET /v1/source` and `externalDocs` in the OpenAPI document; it is also in `GET /v1/status`, `osbc-cli show version` and `osbc-api version`.
- A value that is not a valid offer (not lowercase https, credentials, query, fragment, bad characters, a host that is not a DNS name of two valid labels (not ending in a number, not a one-network name such as .local or .internal) or a public address (not private, loopback, link-local, documentation, translation or reserved), a bad port, over 512 bytes) is refused: `osbc-api` does not start and `osbc-api version` fails.
- `osbc-cli show version` prints the client's and the server's version, license and source URL (text and `-json`; the client's part even when the server cannot be reached, which fails the command); a source URL from the server is shown only when valid; invisible characters (zero-width, marks, BOM) are removed from every text from the server.

## Work Implemented
`internal/buildinfo` (`SourceURL`, `Version`, `CheckSource`), `api.Deps.SourceURL`, `GET /v1/source`, `externalDocs`, `StatusResponse.Source`, the check in `api.New` and in `osbc-api version`, `osbc-cli show version`, `packaging/sbc/Containerfile` build argument and proof, docs (API.md, CLI.md, CODE-LICENSING.md section 8, ROADMAP.md).

## Testing Needed
`make test lint`, the full live suite. Not done: the GUI's about page link (M3).
