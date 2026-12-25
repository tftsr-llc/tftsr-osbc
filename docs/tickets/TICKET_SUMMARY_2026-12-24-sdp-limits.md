# Session descriptions that the media relay cannot answer

## Description

The media relay (RTPEngine) writes every session description again, larger than it came, and returns it as one string that has a fixed largest length. A longer one ended the process, and the audio of every call with it, emergency calls included. The signalling service limited the bytes of a message but not what the relay makes of it. After a few such ends in a short time systemd left the relay down until somebody started it, and no alarm told a crash from which it came back.

## Acceptance Criteria

- No message from a caller or a trunk makes the relay end: INVITE, answer, re-INVITE, UPDATE, PRACK and ACK, with a description alone or in a multipart body, over UDP and TCP.
- Such a request gets a proper SIP answer; the relay's process is the same afterwards, and another call keeps its audio.
- An emergency call is not refused because it has many media sections.
- The numbers are held by a test against the real relay with calls made at random.
- The relay and the signalling service are always started again, and a crash of the relay raises an alarm in plain words.
- The relay itself returns an error where it ended before.
- Refusals are counted and logged with a limit on lines.

## Work Implemented

- **The limit** (`internal/render/egress_limit.go`, `docs/SDP-LIMITS.md`): before a description goes to the relay the script works out how large the relay can write it, from the sections, the payload types, the lines and the earlier descriptions of the call. At most 10 media sections and 48,000 bytes. A count alone does not hold: one section can be as large as many. Lines are counted as the relay reads them.
- **Emergency calls:** the sections over the limit are taken out of an offer (to 36,000 bytes where possible, to leave room for the answer) and declined in the answer to the caller; the first active audio section stays. An answer that is too large is made smaller where it stands, not refused: a refused answer ends the call. The same holds for a call to an emergency number that only the free guarantee admitted. A 488 is left for more than 64 sections or an audio section that is too large by itself.
- **Other lengths:** the To-tag of an answer is limited to 1,024 characters, as tags of requests are. The relay no longer adds its statistics per audio source to its answers (`ssrc-reporting = none`), which nothing used and which grew with what a peer sent.
- **Counters:** `sdp_too_large`, `sdp_too_large_emergency` (raises `emergency.refused`), `sdp_cut_emergency`, `reply_tag_too_long`.
- **Services:** `kamailio` and `rtpengine` have no start limit any more; the pause before a new start is 1 and 2 seconds.
- **Alarm** `media.relay.crashed` (critical), from the first restart that systemd made, for an hour after the last.
- **The relay:** `packaging/rtpengine/rtpengine-mr26.3.1.5-reply-size.patch` (package release 4): a description that is too long is an error of its command, any other string that is too long is left out, and an answer that does not fit in a datagram is replaced by an error.
- `test/ngreplay` sends commands to a relay and reports the sizes of its answers; `test/siprobe` has the scenarios `sdplimit:…`.
- Docs: `SDP-LIMITS.md`, `MONITORING.md`, `ALARMS.md`, `EMERGENCY.md`, `OPERATIONS.md`, `RTPENGINE-BUILD.md`, `TESTING.md`, `THIRD_PARTY_LICENSES.md`.

### For the release notes

- A call with more than 10 media sections is refused with 488 (an emergency call is carried with the first ones).
- The RTPEngine package is release 4. It is built from the inputs that are already pinned: no new source image is needed.

## Testing Needed

- [x] Unit tests of the limits, the units and the alarm.
- [x] Through the script and the relay in a container: every message named above, a call within the limits, an emergency call with too many sections.
- [x] Calls made at random under the limits (three runs of 3,000), and the largest call of each kind.
- [x] The package with the patch, built once from the pinned inputs, beside the one in the image: descriptions that end the old relay (exit 134) get an error from the new one, over UDP and TCP, and the same process answers the next command.
- [ ] The images with the new RTPEngine package, and the whole integration suite on them.
- [ ] On a virtual machine: `rtpengine` ended by a signal several times in a row is always started again, and the alarm shows.
- [ ] Calls with a video room system and with a WebRTC gateway, for the count of sections they use.
