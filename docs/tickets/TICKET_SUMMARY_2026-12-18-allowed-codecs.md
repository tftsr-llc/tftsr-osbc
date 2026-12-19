# Allowed codecs per trunk

## Description

A trunk can name the audio codecs it accepts (`allowed_codecs`). Every other audio codec is taken out of the SDP by the media relay, so the trunk is never offered one and the caller is never answered with one. A call that is left with no allowed audio codec is refused with 488 before the trunk is asked.

## Acceptance Criteria

- `allowed_codecs` is a list of at most 16 codec names (letters, digits, `.`, `-`, `_`; not `all`; no duplicates ignoring case).
- Trunks of one routing rule share the same list.
- Offers and answers on the trunk leg, in both directions, carry only the allowed audio codecs.
- telephone-event, comfort noise, red, text, video and rtx are never removed.
- A call with no allowed audio codec gets 488 and the trunk sees no INVITE; the same holds for the trunk's own re-INVITE.
- A static payload type with no rtpmap line is known by its number; an audio line with port 0 is ignored.
- A trunk with no list is unchanged. An export made before the field existed still imports.

## Work Implemented

- `internal/config`: field, validation, same-list rule per routing rule, configdoc golden and the old-export test.
- `internal/render`: relay flags (`codec-strip-all` plus `codec-except-NAME`), per-dialog storage, reply flags, the script pre-check (`osbc_codecs`).
- Probe scenario `codec-call:OFFER:ANSWER[:REINVITE]` and live tests.
- CONFIG.md and ROADMAP.md.

## Testing Needed

- Unit: `go test ./internal/config ./internal/configdoc ./internal/render`.
- Live (VM): `go test -tags integration -run "Codec|StaticPayload|PortZero|ReInviteWithNoAllowed|VideoAndText|NoAllowedAudio" ./internal/render`, then the full six-package suite.
- Lab: a call between a caller offering G.729 and Opus and a trunk that allows PCMU/PCMA only.
