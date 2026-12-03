# CLI command tree generated from the OpenAPI document

## Description

`osbc-cli` was hand-written per command, so every new API route needed a new client. Every operation the server publishes in its OpenAPI document is now also a command, `api <operation id words>` (`users.update` is `api users update`), read from the server on first use. The document comes from a machine that may not be ours, so it is read strictly and fails closed.

## Acceptance Criteria

- Every operation of the document is either a command or named as withheld by `api list` (a test walks the live document).
- A path must be `/v1/` and plain steps; the host is always the session's; a value typed for a path parameter is checked and escaped; a body is one JSON object or list; all checked before any request is sent.
- A command that writes must be typed in full and asks for `yes` at a terminal, showing the resolved path and body.
- Operations that carry a secret (`login`, `logout`, `password.change`, and any whose body names a password, secret, token, key and the like, or whose schema cannot be fully checked) are withheld; a typed body or query with such a name is refused.
- A hostile document (schema fan-out, cycles, odd keywords, ambiguous ids, too many operations) gives no commands and costs bounded time.

## Work Implemented

- `internal/cli/apitree.go`: `parseOpenAPI`, the fail-closed `schemaCheck` (per-component memo, node budget), `api list`, the generated commands and `apiCall`.
- `internal/cli/shell.go`, `commands.go`: a `full` flag on commands, the tree loaded at first use (also `help api`), cleared on login and logout.
- Docs: CLI.md (the generated api tree), ROADMAP.md.

## Security review

Round 1 found seven items, all addressed: a schema walk that a small hostile document could make run for hours (memoised, budgeted), a secret check that failed open (unknown keywords, free-form objects, other content types, `$ref` siblings, more secret-like names), a typed value read as a command word that picks another operation (such documents are refused), `api list` shadowing, a confirm prompt that did not show the request, stale tree state. Round 2 (four findings, all fixed): the word-overlap check now also covers shortened words, every key of a schema counts against a per-operation and a per-document budget, `format: password` and more secret-like names (auth, otp, jwt, psk, hmac, mfa, pw, pin) are withheld, the confirmation shows up to 2000 characters of the body and how many more are not shown. Round 3 (fixed): a generated command is never reached by a shortened `api` (it could take a line meant for a built-in, `a ack 3`), a verdict reached because of a limit is not kept for other operations. Left as it is: a one-word operation id such as `lis` makes shortened `api lis` ambiguous (fails closed, no run); the secret-name check over-withholds (a field such as `private_key_file`, which holds a path, withholds `config.candidate.set`; `config import` and `configure` are the ways).

## Testing Needed

- `go test -race ./internal/cli/`, `make lint`.
- Against a real server: `api list`, `api users list`, `api audit list ?limit=5`, a write at a terminal (asks, `no` cancels).
- `make integration` (the CLI is not on the live path; run once, alone).
