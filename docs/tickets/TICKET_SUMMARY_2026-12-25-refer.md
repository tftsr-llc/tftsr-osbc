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
- Emergency calls and emergency targets are not transferred.
- A refused or failed transfer leaves the original call up.
- `handle` is refused by validation as not yet available.

## Work Implemented

- Config: `trunks[].refer`, validation, the schema (help and choices, which the API, CLI and web forms are built from); a parallel rule needs one value.
- Render (`internal/render/refer.go`): `route[REFER_GATE]`, `route[REFER_MAY]`, `route[REFER_REWRITE]`, `route[REFER_NO]`, present only when a trunk passes.
- `Refer-To` is rebuilt as the number at the SBC's own address; `Referred-By` keeps the user only; the `NOTIFY` body is cut to its status line.
- Limits: 10 `REFER`s a call, 8192 bytes a `REFER`, 4096 bytes a `NOTIFY` body. Counters `refer_passed`, `refer_refused`.
- Docs: design, CONFIG, EMERGENCY, CDR, TESTING, ROADMAP, README.

### Security review

An independent security review of the first commit asked for changes, made since: the user is extracted whatever the case of the scheme (a
capital scheme leaked the host in `Referred-By`); a NUL byte is refused before any value is matched; the help, CONFIG and design say that the
transfer call runs under the receiving side's permissions; a warning (`refer_unknown_source`) for hostname trunks without sources.
The fixes have not been reviewed again. Covered: toll fraud (target rebuilt, never relayed as written;
permission from the sender's trunk; shared source addresses fail closed), header smuggling (headers removed and rebuilt from checked values),
topology leaks, emergency calls, no path that ends a call. Left, documented in the design: a peer that completes a transfer in its own network
is outside the SBC's rules; an unsolicited `NOTIFY` of event `refer` is relayed; the `REFER` count restarts on the peer node after a takeover.

## Testing Needed

Done: unit tests; `make lint`; `kamailio -c` on the rendered files (one listener, two listeners, topology hidden); the `Refer-To`, `Referred-By`
and `Event` expressions evaluated in Kamailio against accepted and refused values.

Not run (to run later):

- `internal/render/refer_integration_test.go`: `TestReferIsRefusedByDefaultAndTheCallGoesOn`,
  `TestReferIsPassedWithItsProgressAndNothingOfTheNetworkBehind`, `TestRefusedTransfersLeaveTheCallUp`,
  `TestSpacedHeaderNamesAndCapitalSchemesAreRebuilt`, `TestDuplicateAndNulHeadersReachNobody`, `TestANotifyWithANulInItsEventIsNotRelayed`,
  `TestReferIsPassedWithSeveralListenersAndWithTheTopologyHidden` (probe `test/siprobe/refer.go`).
- The full `make integration`.
- Not covered by any test yet: a `REFER` from the caller's side, the new call that follows a passed `REFER`, a pair takeover, a real phone or PBX and a real carrier.

## Open Questions

1. `Refer-To` points at the SBC. Should it point at the receiving peer for carriers that complete the transfer themselves?
2. Should a PSAP trunk be able to transfer an emergency call? Built: no.
3. Is attended transfer (`Replaces`) needed before release?
