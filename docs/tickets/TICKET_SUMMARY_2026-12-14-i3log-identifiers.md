# Ticket summary: NENA i3 logging, slice 4 (emergency call and incident identifiers)

## Description
Fourth slice of NENA i3 logging ([docs/I3-LOGGING.md](../I3-LOGGING.md)): Kamailio makes the emergency call and incident identifiers of NENA-STA-010 for an
emergency call that lacks them, keeps a valid one that arrives, and the LoST query carries the identifiers. The `i3_logging` section now renders and is stored;
no event is sent yet (slices 5 to 7).

## Acceptance Criteria
- An emergency call with no identifiers leaves with one `Call-Info` `emergency-CallId` and one `emergency-IncidentId`, each `urn:emergency:uid:<kind>:<24 hex>:<element_id in lower case>`.
- A valid identifier that arrives (any case, any parameter order, in a list or alone) is kept and no second one is added; the LoST query carries it.
- A malformed one (length, characters, host), one that names this element, one after the 8th `Call-Info` line, or one with the wrong purpose is not used: ours is made, the original is left in the message, and a rate-limited warning is logged.
- The same call (a retransmission) gets the same identifiers; Call-IDs and From-tags cannot be arranged to give two calls the same one.
- A call never inherits the identifiers of another call handled by the same worker.
- Nothing is rendered for a configuration without `i3_logging`; with it, a license without `nena` and `lost` is still refused.
- The section is a candidate and an import like any other; a build without it in the script is unchanged.

## Work Implemented
- `internal/render/kamailio.go`: `route[I3_IDS]`, its call before the dispatch for `$var(emerg) == 1`, the per-request reset, the `LOST_QUERY` use of the settled identifiers, `I3ElementID`/`I3ElementRe` template data; the "not implemented" refusal of `i3_logging` removed.
- `internal/cfgstore/store.go`: the candidate refusal removed.
- Tests: `internal/render/i3log_test.go` (script rules), `internal/render/i3ids_integration_test.go` and `test/siprobe/i3ids.go` (ten Call-Info cases against a running Kamailio, and the queries at the LoST server), cfgstore and API tests now expect the section to be stored.
- Docs: `docs/I3-LOGGING.md` (the identifiers section, order of work), `docs/CONFIG.md`, `docs/ROADMAP.md`, `README.md`.
- Security review (twice): the digest input was never built (an integer first operand turns + into a failing addition, so every made identifier was the same digest; the integration test now requires every made identifier to differ), a re.subst that fails left an old value, stale per-worker variables, a caller naming this element, loose purpose matching, separator collisions in the digest input, and the element's case: all fixed. Not changed: a test call (`urn:service:test.sos`) gets no identifiers; a duplicate kind can be forwarded when a malformed one arrives.

## Testing Needed
- `go test ./...`, `go vet -tags integration ./...`, lint.
- `go test -tags integration -run TestI3IdentifiersInARunningSBC ./internal/render` (passed on tftsr-build-01, x86_64) and the full `make integration`.
- Lab: send an emergency INVITE with no identifiers through a configured SBC and read the forwarded `Call-Info`; repeat with a valid pair from an upstream ESRP and check they are untouched and are what the ECRF's log shows.
