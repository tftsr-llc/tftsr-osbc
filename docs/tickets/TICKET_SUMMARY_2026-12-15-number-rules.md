# Number rules: edit the called number

## Description
Carriers and PSAPs dial differently (a leading 1, a trunk prefix, a national or international form). The SBC could only route on the number as it came.
`number_rules[]` edits the called number before routing (inbound, by source) or before sending (outbound, per destination trunk).

## Acceptance Criteria
- A rule removes digits from the left and right and adds a prefix and a suffix to numbers its pattern takes; the first rule of a stage that matches is applied.
- Inbound rules may be limited by source, outbound rules by destination trunk; routing sees the inbound edit, and a call that moves to another destination keeps it.
- The number of an emergency call is never edited: not a marked call, not an emergency number, not a call routed by location, and not an edit that would produce an emergency number. A rule written for an emergency number is refused.
- The script edits exactly as the Go reference does, on random numbers.
- Invalid or unreachable rules are refused; every value written into the script is validated.
- Configurations without number rules render byte-identical to before.

## Work Implemented
- `internal/numpattern/edit.go`: the reference edit (`Edit`, `Validate`, `Apply`) and `Pattern.MinLen`.
- `internal/config/number_rules.go`: `NumberRule`, validation, part of the pair's shared configuration and of the plan.
- `internal/render/number_rules.go`: inbound statements in `route[DISPATCH]` before the number is read, outbound statements in each trunk's block, one `route(SRC_GROUP)` call.
- Review fixes: a rule that takes a number ends its stage even when the result is too long; a rule that could produce an emergency number is refused (`Pattern.CanYield`); outbound rules are one `route[NUM_OUT]`, so the script does not grow with the trunks.
- Probe scenario `num:NUMBER:caller|attacker`; configuration document section `number_rules`; `docs/CONFIG.md`, `docs/ROADMAP.md`.

## Testing Needed
- Unit tests (edit, validation, render) and the live test with random numbers against the reference (`go test -tags integration ./internal/render/ -run NumberRules`).
- Full integration suite on the build host.
