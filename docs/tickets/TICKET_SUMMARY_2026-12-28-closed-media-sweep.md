# Closed media: configurations the commit rule refuses

## Description
A commit now needs every trunk, and the callers that are no trunk, to say where their audio comes from. Tests, lab files, examples and the refusal text
were checked against that rule.

## Acceptance Criteria
- Every configuration that a test, a lab script or a documentation example commits states where its audio comes from.
- The refusal tells what to set within the 300 characters the web interface shows.

## Work Implemented
- `cmd/osbc-api/integration_test.go` and `test/lab/gen.py`: `media_from_sip_addresses` on every trunk.
- Examples in CONFIG.md, CLI.md, LOADTEST.md, LOST.md and the schema help of `trunks`; CLI.md says what a commit needs.
- `media_not_stated` and `media_open_to_anyone`: what to do stands first, some of the names follow with a count of the rest, and `security` is called the
  callers that are no trunk.

## Testing Needed
- `make integration`, not run (`TestTheManagementServiceRunsUnderSystemdFromTheImage` in particular).
- The lab run with the new `gen.py` files; they pass validation and the commit rule's checks outside the lab.
- The refusal has not been looked at in a browser.
