# Audio with MSRP text in one call

## Description
A call offering audio and an MSRP stream was refused (488), so text that could not be set up cost the caller the audio.

## Acceptance Criteria
- Audio goes ahead whatever the text: no `msrp` section, trunk without the flag, relay down.
- To a trunk that takes MSRP the text is relayed; otherwise the stream is declined (port 0) in its place. Holds and refreshes from either side keep working.
- A hung relay delays one call once; a changed stream ends the text and the offer's audio goes through; a call moved to another trunk takes a new text session.
- Neither side is given the other's address.
- A call carried without its text is counted once and raises `msrp.text.declined`.
- Every other byte crosses as it was sent, and nothing unchecked leaves the SBC.

## Work Implemented
The script cuts message sections out of the SDP (plain or multipart) before the checks and the media relay, and puts a declined stream back toward the side that had it.
For a flagged trunk the relay is given the one message stream, and its stream takes that place toward each side. A query that gets no answer stops further
offers being asked of the relay for 10 s. A call that moves to another trunk ends its session and takes a new one in a branch route.

## Testing Needed
- Unit and live suite.
- With a real handset or PSAP client offering audio and text: that the declined stream is accepted.
- With a real PSAP client: text and audio together, a hold, and a failover to a second trunk.
