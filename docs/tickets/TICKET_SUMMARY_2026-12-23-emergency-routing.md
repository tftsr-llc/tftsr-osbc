# Where emergency calls go: the source last, rules instead of a lookup, and marked calls

## Description

Three cases sent an emergency call to the wrong place, and the configuration could only warn of them. The owner decided each on 2026-12-23.

1. A call to 911 that nothing is written for was offered to the trunks in the order they are written, also to the trunk it came from, which could be the first.
2. With location routing (LoST) on, a 911 call that a call handling system sends out is looked up like any other and can go straight back to that system.
3. A call marked as an emergency to an ordinary number skipped the general routing rules and the number rules, and got `404` when no route had the number.

The review found a fourth case, on every site: a call to 911 whose user part has parameters (`sip:911;phone-context=+1@host`) was recognised as an emergency and then routed by the whole text, so it got `404` wherever LoST did not route it, although EMERGENCY.md promises that form. A fifth, as old: `tel:911` got `403` on every site, because a tel URI has no host and the SBC asks whether the request is for its own.

## Acceptance Criteria

- A 911 call that no rule takes is offered to the trunk it came from after every other trunk of its list. No other trunk drops out of the list. Rules and routes the operator wrote are followed as written. Two trunks that send from one address cannot be told apart, and nothing changes for them.
- A trunk can be set to have its dialled emergency calls follow the routing rules and routes instead of a location lookup. It is off by default. A service URN is still routed by location.
- A marked call to an ordinary number goes by the rules for emergency numbers, then the routes, then the general rules, all with the number as dialled. Only then the number rules edit it once and the same is tried again. It gets `404` only when a call that is not marked would get one too. A marked call that got through before goes where it went. It keeps its priority. A call to 911 never reaches a general rule this way.
- A call to an emergency number with parameters is routed as the number, in the free class too. The trunk gets the number as it was sent. Ordinary numbers are read as before.
- `tel:911`, with parameters too, is taken from a trusted source and routed as `sip:911@host` is, by location where that is on. Every other tel URI gets `403` as before.
- A trace for 911 finds a call to `911;phone-context=+1`.
- A configuration that none of these touches renders byte for byte as before, but for the lines that read an emergency number without its parameters, the check of the host and the digits of a trace.
- The longest lists of rules that loaded before still load.
- The warnings say what is true now.

## Work Implemented

- `internal/config/emergency_net.go`: before the last rule of the 911 safety net, one rule for each trunk of its list that is known by its address and that no route names for the number, with that trunk at the end (`sourceLast`). When no other trunk can share the media of the source, the others are tried and the source is left out.
- `internal/config/emergency_net.go`, `internal/render/routing.go`: with the `emergency` section, the rules for ordinary numbers are read a second time after the route table, for marked calls only. A parallel rule is tried in order for them. The rules are written once, in `route[RULES]`, and called twice: written twice, the longest lists (256 routing rules and 128 number rules) needed more than the 32 MB of private memory a Kamailio process has, so a configuration that loaded before would have been refused.
- `internal/render/routing.go` (`emergencyParameters`): the number that rules and routes are held against loses its parameters when it is an emergency number.
- `internal/render/kamailio.go`: the check of the host lets a tel URI pass when it dials an emergency number; `route[LOST_CLASS]` compares the host of sip and sips URIs only.
- `internal/render/trace.go`: the digits of a number are read without its parameters.
- `internal/render/number_rules.go` (`lastTry`): with the `emergency` section and inbound number rules, the rules and routes are in a route of their own (`route[BY_NUMBER]`) that is called a second time after the number rules. Flag 6 marks a call that got through that way, so that the outbound rules apply to it, also after a failover.
- `trunks[].emergency_by_rules`: validation (needs `lost`, and a trunk known by its address), the check in `route[LOST_CLASS]` (`route[BY_RULES]`), help text (the web interface makes its field from it), export and import.
- Warnings: `emergency_marked_no_route` is gone, because such a call is no longer refused. `emergency_no_route` and `emergency_back_to_source` tell of a call that goes back only where it still does. New: `emergency_not_by_rule`, for calls that used to be told as going back and now go to a third trunk, while a rule shows another one.
- Documentation: EMERGENCY, CONFIG, LOST, ROADMAP.

## Testing Needed

- Automated, done: `go test ./...`. A small reader of the rendered script follows 180,000 calls through about 1,200 random configurations and compares where each goes, and the number the trunk gets, with what the documents say. In the same calls no marked call that was routed before goes elsewhere, and none gets a `404` that an ordinary one would not. The warnings are held against a model that does not use the code of the safety net (18,000 configurations).
- Automated, done, with a real Kamailio (tag `integration`): `internal/render/emergency_routing_integration_test.go`, that is the order for each case of point 1, marked calls, the priority of one at a full trunk, the last try and its failover (flag 6 holds in the failure route), 911 with parameters, tel URIs, the `482` of a call that comes back, the setting with a real location lookup, mutations, and the syntax check of the longest lists. Also 134 older tests about emergencies, LoST, routing, number rules, failover, forking, trace and preemption. One of them (`ok,late,late` of the parallel rule) missed a CANCEL once on a loaded host and passed four times alone; the statements of a fork are the same as before in it.
- Private memory measured (`kamailio -M`): the longest lists with four destinations a rule need 31 MB of the 32 MB, 30 MB before this change. There is little room left for more script.
- Still to run: the whole integration suite, with an image built from this branch. The `osbc-lost` of an older image refuses the field `emergency_by_rules`.
- On the lab: 911 from the ESInet trunk with no rule and no route reaches the other trunk; 911 from the call handling system with `emergency_by_rules` leaves for the ESInet and makes no location query; a call with `Resource-Priority: esnet.1` to a ten-digit number follows the general rule.
- With the ESInet: what it does with a 911 call that is sent out to it, and whether it comes back with the same Call-ID (`482`) or as a new call.
- By hand, in a browser: the new field of a trunk.
