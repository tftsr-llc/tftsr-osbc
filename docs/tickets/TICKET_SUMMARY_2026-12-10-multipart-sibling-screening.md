# Screen sibling parts of a top-level multipart/mixed that has no epilogue

## Description
A security review of PR 168 found that a top-level `multipart/mixed` body with no epilogue is read by the media relay itself, so the pre-relay screen (`edgeBad`, addresses and ICE candidates outside the SDP part) never ran on it. A host-name or mDNS `a=candidate` line (or another address-bearing line) in a sibling non-SDP part such as `text/plain` reached the trunk: the relay rewrites and strips candidates only in the SDP part, the non-SDP check only runs when the body is judged not to be SDP, and the post-relay check had no candidate test. That leaks internal addressing past an SBC whose job is to hide it.

## Acceptance Criteria
- A no-epilogue multipart/mixed with a host-name or mDNS candidate (or an SDP-shaped address line) in a sibling part or the preamble is refused with 488 and nothing reaches the trunk, with the SDP first or last.
- The post-relay check refuses a candidate left anywhere in the body on its own, without relying on the pre-relay screen.
- A legitimate PIDF-LO / EmergencyCallData sibling part with no address line still crosses byte for byte; the NENA preservation guarantees in `docs/EMERGENCY.md` are not weakened.
- `docs/EMERGENCY.md` refusal list states the new refusal.

## Work Implemented
Second follow-up: the whole body is searched once for an encoding header (any fold, comment, quote, a repeat), independent of the structure walk; a repeated `Content-Transfer-Encoding` in a part fails closed; the config regexes allow a fold before the colon and a comment before the value; hexadecimal and three-group addresses are refused in sibling lines. Known limit (decimal and two-group short form) is in `docs/EMERGENCY.md`.

Follow-up from the security review: a part with an encoded header (folded `Content-Transfer-Encoding`, `Content-Encoding`, an unknown transfer encoding) made the structure reader give up and skip the screen; it now sets a flag and the body is refused (488), and the config's encoding regex accepts a folded value and `Content-Encoding`. The screen of the parts beside a relay-read SDP is narrowed to candidates, `IN IP4/IP6` lines and address tokens, so free text such as `T=12:30:05 caller on floor 2.5` crosses.

`internal/render/egress_script.go`: `mpSplit` split into `mpLocate` (where the one SDP part is), `mpDirect` (the relay reads this body itself), `mpSplit` and the new `mpSiblings`; `osbc_mp_split` now screens the bytes around the SDP part with `edgeBad` in the direct case too, setting `$var(mpedge)` (488 before the relay is touched). `scan("post")` refuses `hasCandidate` on the body that is sent. Tests: static (`egress_mp_test.go`, node driver for `osbc_mp_split` and `osbc_post`), live (`nena_integration_test.go`, new `cand` and `mdns` shapes in `test/siprobe/nena.go`), and a mutation test showing each check refuses alone and the leak is visible with both removed. `docs/EMERGENCY.md` updated.

## Testing Needed
`make integration` (full live suite, run by the reviewer); `make lint`; `go test ./internal/render/... ./packaging/...`; `go vet -tags integration ./internal/render/`. Already run live against `osbc-sbc:dev`: the new tests plus the NENA shape and epilogue tests. Not covered: sibling parts of nested multipart bodies where the SDP is not unique (refused by the existing checks), and encodings of a candidate beyond what `hasCandidate` already reads.
