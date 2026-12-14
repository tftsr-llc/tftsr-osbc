# i3 logging: identifiers for test calls

## Description

Owner decision (2026-12-14): a test call (`urn:service:test.sos`) gets the NENA-STA-010 emergency call and incident identifiers too, so the logging path can be exercised without an emergency call.

## Acceptance Criteria

- A test call, or a sub-service of it, from a source that may mark emergency calls gets both identifiers, under the same keep/make rules as an emergency call.
- A test call from any other source gets none.
- A test call gets no emergency limits, priority or relay label.
- Without the `i3_logging` section the render is unchanged.

## Work Implemented

- `$var(i3test)` in the request route, cleared for every request, set from `route[EMERG_SRC]` for a `test.sos` Request-URI; `route[I3_IDS]` runs for it.
- Unit tests, a `testsos` case in the live identifier test, `docs/I3-LOGGING.md`.

## Testing Needed

- Full integration run on the build VM.

## Security review

No security findings. Noted: test calls reach this step only where LoST routing is configured (documented).

## Known limit

Identifiers of a test call look like those of a real one. The event slices must mark test calls by the service URN.
