# A maintenance force ended no call on an SBC with a trunk cap

## Description
With `max_calls` on any trunk, a call to it is in a dialog profile, and the details of the call name the profile as a plain value without a name. The control-socket decoder refused that reply, so `osbc-maint` could read no such call and a force ended none of them: it gave up after its time limit. Introduced with the decoder (#144).

## Acceptance Criteria
- A force ends calls to a capped trunk.

## Work Implemented
- The decoder takes unnamed plain values in a struct, as it did unnamed structs.
- Unit test and live force test with a capped trunk, both failing before. Decoder fuzzed.

## Testing Needed
- On the lab: quiesce and force with calls up on a trunk with `max_calls`.
