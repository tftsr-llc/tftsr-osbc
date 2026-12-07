# CI: one package at a time

## Description

`ci / go` failed on healthy code: `TestPaddedAndSecretLookingSchemasAreWithheldInBoundedTime` took 5.1 s against a limit of 5 s (0.9 s alone on a developer's machine). Many tests hold the code to a wall-clock limit, and the runner, several times slower, runs packages side by side.

## Acceptance Criteria

- CI does not fail such limits because packages compete for the processor.
- No limit stops catching what it is there for.

## Work Implemented

- `make test` takes `TEST_FLAGS`; both CI workflows pass `-p=1` (owner, 2026-12-07). A local `make test` is unchanged.
- The limit of the test above is 10 s: a parser without a bound takes minutes.
- A check in `internal/hygiene`.
- Costs a longer CI run (the job limit is 40 minutes).

## Testing Needed

- `ci / go`. No product code changes.
