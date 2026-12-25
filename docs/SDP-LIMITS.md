# How large a session description may be

The media relay (RTPEngine) rewrites the session description (SDP) of every offer and answer and gives it back to the signalling service in one answer. The
rewritten description is larger than the one that came in, sometimes many times larger, and the relay has limits of its own: a string of its control protocol has at
most 99,999 bytes, and an answer has to fit in one datagram (65,507 bytes). In the relay as it comes from upstream a longer string ended the process, and with it the
audio of every call. The SBC therefore works out how large the answer can get before the relay sees a description, and refuses it when that is too much.

## The limits

| Limit | Value | Reason |
|---|---|---|
| Media sections (`m=` lines) of a call | 10 | the answer at the end of a call lists every section of both sides, and of the recording: with 12 it can miss the datagram |
| Worked-out size of the relay's description | 48,000 bytes | half of what the control protocol carries, because the answer to a recording has the sections of both sides |
| Length of a media type, and of a protocol | 16 and 32 characters | the relay writes them again; the longest in use are shorter |
| To-tag of an answer | 1,024 characters | the same limit that the tags of requests have |

The worked-out size counts what the relay can write for each section (1,700 bytes: keys for every SRTP suite, a DTLS fingerprint, ICE candidates, addresses), the lines
that it copies, a codec for every time a payload type is named, and the lines of the session that it copies into every section. The sizes of the sections are added up. The
relay keeps the sections of a call, so for each place the largest section seen there in the call so far counts, not only the one at hand.

A count of the sections alone would not be enough: one section that repeats itself can be as large as many.

Lines are counted the way the relay reads them: a line ends at a line feed, and only a line that begins with `m=` is a section. A test compares the two readings
for the line ends and spellings that differ between parsers.

What real calls need: a telephone has one section, a call with text and video three, a room system about six (audio, two videos, BFCP, camera control, text). MSRP
streams are taken out before the relay ([MSRP.md](MSRP.md)).

## Where it is checked

Every description that goes to the relay passes `route[SDP_PRECHECK]`, over UDP, TCP and TLS alike: INVITE, re-INVITE, UPDATE, PRACK and ACK, the answers to them, and
the SDP part of a multipart body. A test holds every call of the relay in the script to that check. A script that fails counts as a refusal.

What happens to a message that is too large:

- a request gets a `488 Not Acceptable Here`; a call that is up goes on as it was;
- an answer from the trunk goes to the caller without its description, as every answer whose description is refused. For the call's first INVITE the caller's ACK
  then ends the call on both sides; this is so for an emergency call too. A refused answer to a later re-INVITE does not make the SBC end the call, but the caller
  gets no media in it;
- an ACK cannot be answered: its body does not go to the relay.

## Emergency calls

An emergency call is not refused because it has too many sections. In an offer the sections over the limit are taken out, from the last one back, and when the size
is still too large the largest ones are; the first active audio section always stays. The offer is cut to 36,000 bytes where that can be done, so that the answer
has room left. The media relay and the trunk get the sections that are left, and the caller's answer names the others as declined (port 0, `c=IN IP4 0.0.0.0`) in
their places, as RFC 3264 asks. This is done for up to 64 sections.

An answer to an emergency call is made to fit where it stands, as refusing it would end the call: sections beyond those of the offer go; the others but the first
active audio section (without audio, the first active one) are declined, the declined ones and then the largest first; and a session part or a section that is
still too large keeps only what the call needs, each line once (for the section: its first format, telephone events and real-time text, one key). Message
streams are not counted: the media relay never gets them. Whether a description is an offer or an answer is decided by its own request and reply.
`sdp_cut_emergency` counts both.

This is so for every call to an emergency number from a trusted source, also without an `emergency` section (the free guarantee of
[EMERGENCY.md](EMERGENCY.md)), as well as for the calls of the emergency class.

An emergency call still gets a `488`, or its answer is still refused, when this cannot help:

- a media type of more than 16 characters, or a protocol of more than 32;
- the script that works out the size fails (a script that fails counts as a refusal, for emergency calls too);
- an offer of more than 64 sections, or with no active section;
- an offer whose section that stays is too large by itself;
- an offer in which what would have to go is of a kind the script does not know;
- a body of 32,000 bytes or more (refused as before these limits).

No telephone makes such a call. A refused request is counted as `sdp_too_large_emergency` and raises the alarm `emergency.refused`.

Sections are not simply passed on with port 0: the relay spends nearly as much of its answer on a declined section as on an active one.

## Seeing it

- Counters ([MONITORING.md](MONITORING.md)): `sdp_too_large`, `sdp_too_large_emergency`, `sdp_cut_emergency`, `reply_tag_too_long`.
- One warning per refusal in the journal of the signalling service, with the source and the Call-ID, under the usual limit on lines.
- The alarm `media.relay.crashed` when the relay ended by itself for any reason ([ALARMS.md](ALARMS.md)). Both services are always started again
  ([OPERATIONS.md](OPERATIONS.md#boot-behaviour)).

A refusal does not block its source. A source that keeps sending such descriptions could be counted by the existing block of unknown sources ([CONFIG.md](CONFIG.md)); that is
a proposal and not done. A trunk and an emergency call must never be blocked by it.

## Measured

The largest calls of each kind that the limits let through, with IPv6 addresses and tags of 1,024 characters, in bytes, against the relay of the image
(`TestTheLargestCallsOfEachKindFitInTheRelaysAnswers`):

| Kind | Description | Worked out | Offer | Answer | Recording | End of the call |
|---|---|---|---|---|---|---|
| Plain RTP, 10 sections | 371 | 18,236 | 907 | 907 | 1,812 | 42,251 |
| SRTP, every suite, 10 sections | 381 | 18,246 | 13,307 | 917 | 26,612 | 45,511 |
| SRTP that the trunk asks for, one suite | 371 | 18,236 | 1,757 | 917 | 1,812 | 43,131 |
| SRTP keys, fingerprint and ICE candidates | 13,321 | 37,586 | 13,887 | 4,237 | 24,192 | 47,431 |
| DTLS-SRTP | 2,791 | 21,276 | 13,397 | 3,747 | 26,792 | 46,751 |
| Video, 25 formats, 6 sections | 13,099 | 36,348 | 20,689 | 13,255 | 41,376 | 31,821 |
| One codec named many times | 594 | 42,062 | 8,932 | 8,932 | 17,862 | 14,338 |
| Long header extensions for the whole session | 3,094 | 45,686 | 40,657 | 28,047 | 80,872 | 45,511 |
| Declined sections | 345 | 18,210 | 1,679 | 440 | refused by the relay | 35,971 |

The answer to a recording can be larger than a datagram in the last cases but one. The recording then does not start, and the call is not touched.

## Tests

The tests are in `internal/render` (tag `integration`, image `osbc-sbc:dev`), to be run by name:

- `TestAnSDPTooLargeForTheRelayIsRefusedAndOtherCallsKeepTheirAudio`: each message, over UDP and TCP, through the script and the relay, with a call beside it.
- `TestAnEmergencyCallWithTooManySectionsIsCarriedWithTheFirst`.
- `TestTheRelayCarriesWhateverTheLimitsLetThrough`: calls made at random under the limits. `OSBC_IT_FUZZ_SEED` and `OSBC_IT_FUZZ_CALLS` set the run.
- `TestTheScriptCountsAtLeastTheSectionsTheRelayFinds` and `TestTheLargestCallsOfEachKindFitInTheRelaysAnswers`.

A new version of the relay can write more for a section: run them again before it is taken into the image, and correct `LIM_FIXED` in `internal/render/egress_limit.go` if needed.
