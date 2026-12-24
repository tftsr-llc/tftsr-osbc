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
- `tel:911`, with parameters too, is taken from a trusted source and routed as `sip:911@host` is, by location where that is on. Every other tel URI gets `403` as before, also `tel:911;x@15551234567`: Kamailio takes what follows the @ as the number, so it dials 15551234567.
- A trace for 911 finds a call to `911;phone-context=+1`.
- A configuration that none of these touches renders byte for byte as before, but for the lines that read an emergency number without its parameters, the check of the host and the digits of a trace.
- The longest lists of rules that could be used before can still be used: the service starts with them and takes a call.
- A configuration too large for the memory is refused before anything restarts, in words an operator understands.
- No test run sends anything to a host that the person who starts it did not name.
- The warnings say what is true now.

## Work Implemented

- `internal/config/emergency_net.go`: before the last rule of the 911 safety net, one rule for each trunk of its list that is known by its address and that no route names for the number, with that trunk at the end (`sourceLast`). When no other trunk can share the media of the source, the others are tried and the source is left out.
- `internal/config/emergency_net.go`, `internal/render/routing.go`: with the `emergency` section, the rules for ordinary numbers are read a second time after the route table, for marked calls only. A parallel rule is tried in order for them. The rules are written once, in `route[RULES]`, and called twice: written twice, the longest lists (256 routing rules and 128 number rules) needed more than the 32 MB of private memory a Kamailio process has, so a configuration that loaded before would have been refused.
- `internal/render/routing.go` (`emergencyParameters`): the number that rules and routes are held against loses its parameters when it is an emergency number.
- `internal/render/kamailio.go`: the check of the host lets a tel URI pass when it dials an emergency number; `route[LOST_CLASS]` compares the host of sip and sips URIs only.
- `internal/render/trace.go`: the digits of a number are read without its parameters.
- `internal/render/number_rules.go` (`lastTry`): with the `emergency` section and inbound number rules, the rules and routes are in a route of their own (`route[BY_NUMBER]`) that is called a second time after the number rules. Flag 6 marks a call that got through that way, so that the outbound rules apply to it, also after a failover.
- `trunks[].emergency_by_rules`: validation (needs `lost`, and a trunk known by its address), the check in `route[LOST_CLASS]` (`route[BY_RULES]`), help text (the web interface makes its field from it), export and import.
- `internal/config/memory.go`: a Kamailio process has 192 MB of private memory (32 before), and the check of a configuration gets 144, before a commit and in an upgrade. The check ends before everything is loaded, so what only just passes could fail to start with calls up. When Kamailio says that the memory ran out, or the check passes with ample memory (512 MB), the message says that the configuration is too large.
- The harness of the integration tests has no address of a capture receiver any more: `OSBC_IT_CAPTURE=host:port` names one, and without it no copy is sent.
- Warnings: `emergency_marked_no_route` is gone, because such a call is no longer refused. `emergency_no_route` and `emergency_back_to_source` tell of a call that goes back only where it still does. New: `emergency_not_by_rule`, for calls that used to be told as going back and now go to a third trunk, while a rule shows another one.
- Documentation: EMERGENCY, CONFIG, LOST, ROADMAP.

## Testing Needed

- Automated, done: `go test ./...`. A small reader of the rendered script follows 180,000 calls through about 1,200 random configurations and compares where each goes, and the number the trunk gets, with what the documents say. In the same calls no marked call that was routed before goes elsewhere, and none gets a `404` that an ordinary one would not. The warnings are held against a model that does not use the code of the safety net (18,000 configurations).
- Automated, done, with a real Kamailio (tag `integration`): `internal/render/emergency_routing_integration_test.go`, that is the order for each case of point 1, marked calls, the priority of one at a full trunk, the last try and its failover (flag 6 holds in the failure route), 911 with parameters, tel URIs, the `482` of a call that comes back, the setting with a real location lookup, mutations, and the syntax check of the longest lists. Also 134 older tests about emergencies, LoST, routing, number rules, failover, forking, trace and preemption. One of them (`ok,late,late` of the parallel rule) missed a CANCEL once on a loaded host and passed four times alone; the statements of a fork are the same as before in it.
- Also with a real Kamailio: 1,069 forms of a Request-URI, of which everything the script takes for 911 dials 911; a start with 1,000 trunks with both limits and the longest lists, and a call through it; the refusal of a configuration that is too large. That one needs no smaller limit in the test: 1,000 trunks with `emergency_reserved` and `preemption` are valid and do not fit.
- Private memory measured, in MB. "Check" is the least the check passes with, "used" the most a process has taken after the start; a call added nothing to it.

| Configuration | Check | Used | Started with 32 |
|---|---|---|---|
| 1 trunk | 9 | 8.1 | yes |
| Longest lists (256 rules with 4 destinations, 128 number rules) | 30 | 29.6 | yes |
| 100 trunks with both limits, longest lists | 42 | 41.5 | no |
| 1,000 trunks | 54 | 53.1 | no |
| 1,000 trunks with both limits | 80 | 79.3 | no |
| 1,000 trunks with both limits, longest lists | 117 | 116.2 | no |
| The same with LoST, HA, SIPREC, capture, MSRP, i3 logging, topology hiding, 8 listen addresses | 133 | 131.6 | not tried |

- The largest of them has 176 processes and 888 MB of resident memory after a call (shared pages counted once), and answers 6 s after its launch. Its check takes 0.4 s, and the longest check that passed took 3.3 s with its container (150 trunks with 7 alternates). The limit is 30 s, so a machine half as fast has room. All of it on an emulated processor, on a busy host.
- Reserved memory: each process adds the whole 192 MB to what the kernel counts as committed (28.5 GB more for 174 processes than with 32 MB). With `vm.overcommit_memory` 0 the start worked with 100 GB committed on a machine of 12 GB. With 2 it was not tried: by the kernel's rule it cannot work on such a machine, and it could not with 32 MB either.
- Open: 1,000 trunks do not fit when every one has options that write much of the script (docs/CONFIG.md has the numbers, from 953 with `emergency_by_rules` to 50 with nearly everything). Such a configuration is refused, never applied.
- Still to run: the whole integration suite, with an image built from this branch. The `osbc-lost` of an older image refuses the field `emergency_by_rules`.
- On the lab: 911 from the ESInet trunk with no rule and no route reaches the other trunk; 911 from the call handling system with `emergency_by_rules` leaves for the ESInet and makes no location query; a call with `Resource-Priority: esnet.1` to a ten-digit number follows the general rule.
- With the ESInet: what it does with a 911 call that is sent out to it, and whether it comes back with the same Call-ID (`482`) or as a new call.
- By hand, in a browser: the new field of a trunk.
