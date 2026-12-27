# REFER call transfer, pass mode

## Description

Owner decision of 2026-12-25 (replaces the 2026-12-03 decision that `REFER` stays refused): call transfer is set per trunk with `trunks[].refer`:
`refuse` (default), `pass` (forward the `REFER` and its `NOTIFY` progress to the other side) or `handle` (the SBC places the transfer call; a later slice).
Design: [REFER](../design/refer.md).

## Acceptance Criteria

- The default refuses a `REFER` with `405`; the rendered files of a configuration with no `pass` trunk are unchanged.
- With `pass`, a `REFER` from that trunk reaches the other side and its `NOTIFY` progress comes back.
- A transfer target is judged by the routing and permission rules of a new call.
- No internal address crosses in `Refer-To`, `Referred-By` or the `NOTIFY` body.
- Only a trunk marked `psap: true` transfers an emergency call (one it answered) or names an emergency number; the caller's side never.
- A PSAP's transfer of a 911 call with a FIPS code reaches the ESInet trunk the call came in on with the code as sent and no internal host.
- When the transfer call comes back through the SBC (`refer_to: "sbc"`), it is spared the rate limits, without going over a paid limit unless it dials an emergency number or a listed transfer code.
- Attended transfer: `Replaces` is passed only for a call the sender is a party of; the transfer call reaches that call's trunk and can only replace.
- A refused or failed transfer leaves the original call up.
- `handle` is refused by validation as not yet available.

## Work Implemented

- Config: `trunks[].refer`, validation, the schema (help and choices, which the API, CLI and web forms are built from); a parallel rule needs one value.
- Render (`internal/render/refer.go`): `route[REFER_GATE]`, `route[REFER_MAY]`, `route[REFER_REWRITE]`, `route[REFER_NO]`, present only when a trunk passes.
- `Refer-To` is rebuilt as the number at the SBC's own address; `Referred-By` keeps the user only; the `NOTIFY` body is cut to its status line.
- Added: `trunks[].psap`; `Replaces` (tables `xdlg`, `xfer`, replicated); location headers on a PSAP's emergency transfer; a 128-byte bound on the `NOTIFY` `Event`.
- Added: `trunks[].refer_to` (`sbc` or `peer`; a PSAP's emergency transfer defaults to `peer`) and `trunks[].transfer_codes`.
- Limits: 10 `REFER`s a call, 8192 bytes a `REFER`, 4096 bytes a `NOTIFY` body. Counters `refer_passed`, `refer_refused`.
- Docs: design, CONFIG, EMERGENCY, CDR, TESTING, ROADMAP, README.

### After merging `main` (no call is dropped, relay ownership, the Kamailio tm patch)

- Each expected transfer call now ends on its own, a minute after its `REFER` (before, a later `REFER` to the same number kept an earlier one, so one `INVITE` too many could be recognised).
- A recognised transfer call now has all of a strong emergency marker, so unanswered it rings until a side ends it (preemption, the reason it did not, is gone).
- The calls a `Replaces` may name are kept as long as the call slots, not for `timers.max_call_seconds` (calls now go on past it).

### After the second security review (no critical or high finding)

- A transfer call that replaces a call stays on that call's trunk: a routing rule's destination list and the location routing's default trunk no longer apply to it.
- Every `INVITE` whose `Replaces` names a call the SBC holds gets `Require: replaces`; a challenged and retried transfer call is still recognised (three further tries). Chosen over refusing such an `INVITE`, which could block a legitimate transfer of a 911 call.
- With several listeners (and no `topology_hiding`) an expected call is known by its listener as well as its source address.
- A call that dials an emergency number is counted, logged and marked like any other, also when it was an expected transfer call.
- A 911 center transfers an emergency call only once it is answered.
- With several listeners, one address on two listeners is two sides of a transfer.
- A call to an emergency destination never gets `Require: replaces`.

### Security review

An independent security review of the first commit asked for changes, made since: the user is extracted whatever the case of the scheme (a
capital scheme leaked the host in `Referred-By`); a NUL byte is refused before any value is matched; the help, CONFIG and design say that the
transfer call runs under the receiving side's permissions; a warning (`refer_unknown_source`) for hostname trunks without sources.
A re-review approved the fixes (8561855e). The PSAP and attended-transfer changes have not been reviewed yet. Covered: toll fraud (target rebuilt, never relayed as written;
permission from the sender's trunk; shared source addresses fail closed), header smuggling (headers removed and rebuilt from checked values),
topology leaks, emergency calls, no path that ends a call. Left, documented in the design: a peer that completes a transfer in its own network
is outside the SBC's rules; an unsolicited `NOTIFY` of event `refer` is relayed; the `REFER` count restarts on the peer node after a takeover.

## Testing Needed

Done: unit tests; `make lint`; `kamailio -c` on the rendered files (one listener, two listeners, topology hidden); the `Refer-To`, `Referred-By`
and `Event` expressions evaluated in Kamailio against accepted and refused values, and the `Replaces` and address-header expressions too.

Run after the merge: the tests of `internal/render/refer_integration_test.go` on the lab image (all pass, with
`TestAnExpectedTransferCallIsNotKeptByALaterRefer`, `TestTheReplacingCallDoesNotFollowARulesList` and
`TestARetriedTransferCallMayStillOnlyReplace`, new).

Not run (to run later):

- The full `make integration`.
- Not covered by any test yet: a `REFER` from the caller's side, the priority of a PSAP's transfer call at a full trunk or rate limit, a pair takeover, several listeners with an expected transfer call, a transfer call that dials an emergency number, a real phone or PBX and a real carrier.
- Left as is: a transfer code that is not an emergency number is taken by whichever `INVITE` from that side dials it first; the two cannot be told apart.

## Open Questions

1. Does any PSAP use attended transfer (`Replaces`) toward the ESInet? It is pointed at the SBC.
2. In `sbc` mode an attended transfer of an emergency call cannot go over a license or trunk limit. Accept that?
