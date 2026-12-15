# MSRP relay engine (first slice)

## Description

Text-to-911 and RCS use MSRP. The SBC refuses any offer with an MSRP stream (488) because RTPEngine cannot relay it and the SDP would show the
sender's address. This slice builds the part that does the relaying: a Go library with the MSRP frame format, URIs and a back-to-back relay
between two legs. It is not connected to Kamailio yet.

## Acceptance Criteria

- A frame is read with limits on lines, headers and body; a body is found by its end line; what is accepted is written and read back as the same frame (fuzzed).
- A URI with user information, a zone, a name for an IPv6 literal or any other transport than tcp is refused.
- A session has two legs; a peer is bound by the session identifier of its first frame, from an address on the leg's list, one connection per leg.
- A leg the relay connects out on connects only to a literal address on its list.
- A SEND or REPORT crosses with both paths rewritten, and the caller's own path never reaches the other side; only the listed headers cross.
- Content type, message size, request rate, requests waiting and messages under way are limited; every refusal is answered with the status the RFC allows.
- A request without an answer ends with 408 to its sender; idle sessions, stalled frames and malformed frames end the session; a dropped connection does not.

## Work Implemented

- `internal/msrp/frame.go`, `uri.go`, `relay.go` and their tests (`frame_test.go`, `uri_test.go`, `relay_test.go`), `docs/MSRP.md`, the roadmap.

## Testing Needed

- `go test -race ./internal/msrp/` and the fuzz targets (`FuzzReadFrame`, `FuzzParseURI`).
- Later slices: live tests through Kamailio with the call generator on both legs.
