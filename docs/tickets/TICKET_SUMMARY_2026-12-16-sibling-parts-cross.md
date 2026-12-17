# Parts beside the SDP cross as they were sent

## Description
A call was refused (488) when a part beside the SDP (location, emergency call data, text) contained an IP address or an ICE candidate. The owner decided that
for a trunk or an allowed source these parts cross unchanged. This replaces the planned allowlist.

## Acceptance Criteria
- The contents of non-SDP parts cross byte for byte, addresses, candidates and `msrp:` URIs included, in requests and answers.
- The SDP part is anchored and checked as before. Preamble, epilogue, encoded parts, two SDP parts and unreadable structures are refused as before.
- A part that could hide a multipart delimiter, or that holds an SDP media or connection line, is still screened.
- No new traffic is opened to any address.

## Work Implemented
The egress script reads the body without the contents of the other parts, only when it locates exactly one SDP part. The `a=ssrc` cname correction no longer
edits those parts. Tests and `docs/EMERGENCY.md` updated.

## Testing Needed
- Unit and live suite.
- A real handset or carrier location delivery whose PIDF-LO or EmergencyCallData carries an address, to a real PSAP.

**Effect to know about:** internal addresses written in these parts now reach the far side.
