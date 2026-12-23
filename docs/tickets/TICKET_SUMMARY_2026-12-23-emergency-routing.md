# Where emergency calls go: the source last, rules instead of a lookup, and marked calls

## Description

Three cases sent an emergency call to the wrong place, and the configuration could only warn of them. The owner decided each on 2026-12-23.

1. A call to 911 that nothing is written for was offered to the trunks in the order they are written, also to the trunk it came from, which could be the first.
2. With location routing (LoST) on, a 911 call that a call handling system sends out is looked up like any other and can go straight back to that system.
3. A call marked as an emergency to an ordinary number skipped the general routing rules, and got `404` when no route had the number.

## Acceptance Criteria

- A 911 call that no rule takes is offered to the trunk it came from after every other trunk of its list. No other trunk drops out of the list. Rules and routes the operator wrote are followed as written. Two trunks that send from one address cannot be told apart, and nothing changes for them.
- A trunk can be set to have its dialled emergency calls follow the routing rules and routes instead of a location lookup. It is off by default. A service URN is still routed by location.
- A marked call to an ordinary number goes by the rules for emergency numbers, then the routes, then the general rules, and gets `404` only when nothing fits. It keeps its priority. A call to 911 never reaches a general rule this way.
- A configuration that none of the three touches renders byte for byte as before.
- The warnings say what is true now.

## Work Implemented

- `internal/config/emergency_net.go`: before the last rule of the 911 safety net, one rule for each trunk of its list that is known by its address and that no route names for the number, with that trunk at the end (`sourceLast`). When no other trunk can share the media of the source, the others are tried and the source is left out.
- `internal/config/emergency_net.go`, `internal/render/routing.go`: with the `emergency` section, the rules for ordinary numbers are written a second time after the route table, for marked calls only. A parallel rule is tried in order for them.
- `trunks[].emergency_by_rules`: validation (needs `lost`, and a trunk known by its address), the check in `route[LOST_CLASS]` (`route[BY_RULES]`), help text (the web interface makes its field from it), export and import.
- Warnings: `emergency_marked_no_route` is gone, because such a call is no longer refused. `emergency_no_route` and `emergency_back_to_source` tell of a call that goes back only where it still does. New: `emergency_not_by_rule`, for calls that used to be told as going back and now go to a third trunk, while a rule shows another one.
- Documentation: EMERGENCY, CONFIG, LOST, ROADMAP.

## Testing Needed

- Automated, done: `go test ./...`. A small reader of the rendered script follows 60,000 calls through about 1,200 random configurations and compares where each goes with what the documents say. The warnings are held against a model that does not use the code of the safety net (18,000 configurations).
- Automated, written and not run yet: `internal/render/emergency_routing_integration_test.go` (a real Kamailio, tag `integration`): the order for each case of point 1 with a mutation, marked calls, the setting with a real location lookup, and the syntax check of the longest rule list. The whole integration suite has to be run too.
- On the lab: 911 from the ESInet trunk with no rule and no route reaches the other trunk; 911 from the call handling system with `emergency_by_rules` leaves for the ESInet and makes no location query; a call with `Resource-Priority: esnet.1` to a ten-digit number follows the general rule.
- With the ESInet: what it does with a 911 call that is sent out to it, and whether it comes back with the same Call-ID (`482`) or as a new call.
- By hand, in a browser: the new field of a trunk.
