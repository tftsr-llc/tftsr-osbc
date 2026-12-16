# Audio with MSRP text in one call

## Description
A call offering audio and an MSRP stream was refused (488), so text that could not be set up cost the caller the audio.

## Acceptance Criteria
- Audio goes ahead whatever the text: no `msrp` section, trunk without the flag, relay down.
- The text stream is declined (port 0) in its place; holds and refreshes from either side keep working.
- Every other byte crosses as it was sent, and nothing unchecked leaves the SBC.

## Work Implemented
The script cuts message sections out of the SDP (plain or multipart) before the checks and the media relay, and puts a declined stream back toward the side that had it.

## Testing Needed
- Unit and live suite.
- With a real handset or PSAP client offering audio and text: that the declined stream is accepted.
- Still to come: relaying the text on such a call, the alarm and counter for declined text, failover.
