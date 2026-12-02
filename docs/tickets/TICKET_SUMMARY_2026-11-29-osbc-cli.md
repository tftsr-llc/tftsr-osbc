# OSBC: osbc-cli, the command line client of the management API

## Description
Operators had the API and nothing to type. `osbc-cli` is a hierarchical shell, a one-shot command and a script runner over the API: the same
operations, the same roles and the same validation, because it only calls the API.

## Acceptance Criteria
- Connects only over https with a verified certificate (given CA or system roots, no switch to disable); never sends a token to another server than the session's.
- `login` keeps a session (token, never the password) in a 0600 file that others cannot read and that is not a link; passwords are asked without echo on a terminal, or from standard input with `-password-stdin`; API tokens work from a 0600 file or the environment.
- show: whoami, status, config running/candidate/diff/versions (optionally a path), users, tokens, audit, audit verify; JSON output; users and tokens managed.
- Configuration mode: edit by path (get/set/unset/append with indexes and key=value selectors, large numbers kept exactly), save, diff, discard, load running, commit (with confirm), confirm, rollback, versions; the server's refusal is shown with its reason and the edits stay; a conflict is explained.
- Scripts (-f, standard input) run in order and stop at the first failure; a one-shot command returns 1 on failure; usage mistakes return 2.
- Text from the server cannot move the cursor or forge a line on the terminal.
- Words may be abbreviated when unambiguous; `?` and `help` list the commands under a word.

## Work Implemented
`internal/cli` (path editing, client, session, shell, commands, configuration mode, terminal handling for Linux and macOS), `cmd/osbc-cli`, `docs/CLI.md`, the image installs it. Tests run the real API (route table, auth, audit, configuration store) behind a TLS test server.

## Testing Needed
`make test lint`, the full live suite. Not done: tab completion and history, a command tree generated from the OpenAPI document.
