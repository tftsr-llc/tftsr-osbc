# Live test of a nested multipart SDP inside a call

## Description

The nested-multipart SDP handling (#75) was live-tested only in the first INVITE. A re-INVITE and an UPDATE go through the same script, but nothing proved it on the wire, and a refused in-dialog request must not harm the call's media.

## Acceptance Criteria

- A re-INVITE and an UPDATE with the SDP in `multipart/mixed`, `alternative`, `related` and `mixed-alt` reach the trunk with the SDP anchored, the Content-Length right, the other parts and the Content-Type byte for byte; the trunk's answer in the same shape reaches the caller anchored and kept.
- A re-INVITE or UPDATE with two SDP parts, a body that is too deep, or an address in another part (also behind a non-breaking space or a vertical tab) is refused (488, 503 for too deep), never relayed, and the relay is not touched: the call's session stays and its endpoint is the one before (the refused offer is on another port, and a query of the relay shows it never arrived).
- A mutation test shows the probe sees the difference.

## Work Implemented

- `test/siprobe/main.go`: `nestedInDialog` (scenarios `nested-reinvite:SHAPE` and `nested-update:SHAPE`); a nested body is built for UPDATE too.
- `internal/render/kamailio_integration_test.go`: live tests (the shapes, the refusals with the relay's state checked, two mutations).
- **A real bug found and fixed:** `edgeBad` in `internal/render/egress_script.go` (the check of the bytes around the SDP, before the relay) read lines and white space more narrowly than the check after the relay, so a connection line behind a non-breaking space or a vertical tab was refused only after the relay had applied the offer (the endpoint of the call moved, no address reached the trunk). It now reads the same two ways; unit cases and live probes `alt-nbsp` and `alt-vt` cover it.
- Docs: ROADMAP.

## Security review

Round 1 found the bug above, a refusal check that could not fail (`media=alive` only says the relay still lists the call; the probe now offers another port and checks the endpoint), and probe robustness (Call-ID filtering, unknown shapes refused, the Contact of the answer). The answer side of a re-INVITE (the relay accepts a bad answer, the caller then gets an SDP with no media; nothing leaks) is as it was. Not live-tested: PRACK, a late offer in a dialog with the answer in the ACK, a 183 with a nested SDP (handled by the same code).

## Testing Needed

- `go test -race -tags integration -run 'NestedMultipartSDPInAReinvite|NestedMultipartInADialog|ProbeDetectsNestedMultipartInAReinvite' ./internal/render/` (about 20 s), then the full `make integration`.

Round 2 (the fix of `edgeBad` reviewed with a differential fuzz of 2.4 million bodies against the post-relay scan: no body that the post-relay scan refuses passes `edgeBad`): a failed query of the relay is "moved=unknown" and fails the test (it was "not moved"); a comment says `edgeBad` relies on the scan of the whole body before it; the store of the cname-fixed body is checked (a failed store would have left the previous message's body, another caller's, to be installed: refused; not testable live, the node harness stubs the store); two unit cases that must pass (UTF-8 civic text with 0x85 bytes) and one that pins the refusal of a fingerprint outside the SDP part. Known: the new readings can refuse a stray line such as `Wąx=10.5` in a non-SDP part (the old reading passed it and the post-relay scan passes it); no PIDF-LO is affected (every XML line starts with `<`).
