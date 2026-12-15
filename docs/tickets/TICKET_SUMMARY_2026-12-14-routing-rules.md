# Ordered routing rules

## Description
A call's trunk was picked by the number's longest prefix alone. Operators need to route by where a call comes from as well, in an order they write
(docs/AUDIOCODES-GAP-ANALYSIS.md, sections 1 and 2). This is the first slice of the roadmap's ordered routing item.

## Acceptance Criteria
- Rules are read top down before `routes[]`; the first whose source and prefix conditions hold picks the trunk.
- A source is a trunk or a classification rule; a trunk that its address cannot tell apart is refused as a source.
- Rules that can never be reached are refused.
- An emergency call is taken only by a rule whose prefix names an emergency number.
- A configuration without rules renders byte-identical to before.
- The rules travel with export/import and HA replication.

## Work Implemented
- `internal/config/routing.go`: model and validation; the explicit rules are part of the call-processing model.
- `internal/render/routing.go`: tests in `route[DISPATCH]` before the route table; `route[SRC_GROUP]` works out the source.
- `routing` section in the configuration document and in the shared part of an HA pair.
- With rules, a retransmission of a call still being set up is absorbed before routing, so it cannot be routed or refused differently.
- Docs: `docs/CONFIG.md`.
- Tests: validation, render, export/import, live (source by rule and by trunk, prefix, rule order, 911 past a catch-all, a trunk admitted by a classification rule) with a mutation check.

## Testing Needed
- Full integration suite on the build host.
- Not covered live: rules with several listeners, rules over IPv6, rules with `lost` configured.
