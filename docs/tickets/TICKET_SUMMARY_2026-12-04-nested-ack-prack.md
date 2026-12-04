# Nested multipart SDP in the ACK of a late-offer call and in a PRACK: live tests

## Description
The SDP of a late-offer call's answer travels in the ACK (or in a PRACK for a reliable 183). The egress script reads the same structure there as in an INVITE; this was only live-tested for INVITE, re-INVITE, UPDATE and 183.

## Acceptance Criteria
- A nested multipart SDP in the ACK of a late-offer call, and in a PRACK, is given to the relay alone, comes out anchored on the relay's address, and every other byte (Content-Type, parts, boundaries, Content-Length) is kept.
- An ACK or a PRACK with two SDPs, four levels, or an address in another part is not relayed to the trunk, and the call's media is untouched.

## Work Implemented
Two probe scenarios (`nested-lateack:SHAPE`, `nested-prack:SHAPE`) and two live tests. No change to the signalling configuration was needed: the existing path already covers ACK and PRACK. Checked that the tests are not vacuous by turning the refusal expectation round (the refused cases print `trunk=none media=alive`).

## Testing Needed
Done live (Kamailio 6.1.5). Not covered: the shapes `alt-nbsp`, `alt-vt` and `alt-cand` in an ACK or a PRACK (they are refused for the INVITE by the same check), and a PRACK without 100rel.

## Security review
The tests are not vacuous (removing the flattening turns the good shapes into refusals) and no way was found for an ACK or a PRACK SDP to reach the trunk without the relay. Fixed after the review: the refusal tests also assert that the relay was not moved (a check after the relay would still have moved it: proved by turning the edge check off), the short-form candidate, non-breaking space and vertical tab shapes are covered for both methods, the PRACK refusal code is asserted (488 or 503), the good shapes assert the relay learned the caller's port, the trunk's INVITE is matched by call. Found and left open (roadmap): an ACK in an early dialog is relayed; a refused late-offer ACK leaves the call half up until the no-ACK timeout; the next hop of an ACK that matches a transaction.
