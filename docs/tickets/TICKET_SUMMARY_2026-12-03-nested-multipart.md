# SDP inside a nested multipart

## Description

The media relay reads an SDP only as the body or as a part of a top-level `multipart/mixed`. A call whose SDP is in `multipart/alternative`, `multipart/related` or a multipart inside a multipart was refused with a 503. NG911 uses the top-level `mixed` form, but other peers do not.

## Acceptance Criteria

- Such a call is anchored in the request and in the answer, and every byte of the body outside the SDP part (parts, part headers, boundaries, preamble, epilogue) and the Content-Type cross as they were sent.
- When the structure is not read with certainty (more than one SDP, an encoded part, an odd header, more than three levels or 16 parts, a bad boundary, no closing delimiter) the message is left to the checks that refused it before.
- The body that is sent is still checked address by address: a part that names the caller's address is refused.

## Work Implemented

- `internal/render/egress_script.go`: the reader (`mpSplit`) and `osbc_mp_split` / `osbc_mp_join`.
- `internal/render/kamailio.go`: `route[MP_FLATTEN]` and `route[MP_JOIN]` around the relay call of requests and of answers.
- `test/siprobe`: scenarios `nested-<shape>`; live tests; a mutation test; a node-driven unit test of the reader with 24 cases (skipped without node).
- `docs/CONFIG.md`, `docs/ROADMAP.md`.

## Testing Needed

- `go test -race ./...`, `make lint`, `make integration`.
- With a peer that sends `multipart/alternative` SDP: the call is anchored and the other parts arrive unchanged.

## Security review

Fixed: the bytes outside the SDP part (which the relay never sees) may carry no address and no candidate in any form, checked before the relay is touched (an address or a short-form candidate in a text part crossed before); every piece is stored or the message is refused, and the variables are cleared first (a failed store could have put another caller's parts back); `set_body` results are checked; a second or compact Content-Type is not flattened; the compact `c:` part header is read as Content-Type; caps on the Content-Type (1 KB, 16 parameters) and on part headers (4 KB). Tests: the reader's cases (compact header, lone CR, a delimiter after the closing one, the same boundary, 8-bit bytes, caps), the edge check, hostile input in bounded time, the answer direction with an address in another part. Documented: nested `multipart/related` is refused by the several-SDPs rule; the replay of a retransmitted 2xx keeps joined bodies up to 8 KB. Not tested live: re-INVITE, UPDATE, PRACK and late-offer bodies in nested form (they take the same two routes), and two messages in one worker (the variables are cleared on every message).
