# Number patterns in routing rules

## Description
A routing rule could match a number by its leading digits alone. Rules now also take a pattern for the whole number. The pattern engine is a
package of its own, for number manipulation to use next.

## Acceptance Criteria
- A pattern is digits, `x`, `[...]` and a trailing `*`, matched against the whole number; anything else is refused.
- The expression the script tests with agrees with the reference matcher on random input.
- A rule takes an emergency call only if it is written for that number digit for digit.
- Rules that can never be reached are refused, patterns included.
- Configurations without patterns render byte-identical to before.

## Work Implemented
- `internal/numpattern`: parse, match, expression, containment.
- `routing[].pattern`, exclusive with `prefix`; a prefix is read as the pattern `prefix*`.
- Docs: `docs/CONFIG.md`.
- Tests: package (with a randomized agreement test), validation, render, configuration document.

## Testing Needed
- Live test of a pattern rule in Kamailio; full integration suite on the build host.
