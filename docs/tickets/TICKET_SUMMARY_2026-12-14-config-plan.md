# Call-processing model that today's configuration compiles into

## Description
First step of the configuration schema v2 (docs/AUDIOCODES-GAP-ANALYSIS.md, section 7). Explicit classification and ordered routing need one internal model that both the existing
`trunks`, `routes` and `allowed_sources` and the future entities compile into, so that there is one path through the renderer.

## Acceptance Criteria
- Trunks, routes and allowed sources compile into groups, classification rules and routing rules.
- The renderer works from the model for trusted sources, emergency-eligible sources, trusted host names and routes.
- Generated files are byte-identical to before for every existing fixture.
- Unknown configuration fields are still refused.

## Work Implemented
- `internal/config/plan.go`: `Config.Plan()`, with `Plan.Hosts()` and `Plan.EmergencySources()`.
- `Config.EmergencySources()` (used by validation) reads the model, so validation and rendering cannot disagree.
- `internal/render`: the trusted tables, `route[SRC_TRUSTED]`, the emergency tables, the DNS names, the route lookup and the route table come from the model.
- Golden files in `internal/config/testdata/plan`.
- Byte identity checked once by rendering every configuration of the render unit tests and the golden fixtures with the old and the new code (142 distinct renders, no difference).

## Testing Needed
- Full integration suite on the build host.
- Not in this change: `schema_version` and the explicit v2 entities.
