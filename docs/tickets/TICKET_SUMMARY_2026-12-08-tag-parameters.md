# One call cannot reach the media of another

## Description
Some media relay delete commands are built as one text from Call-ID and tags, and are split at spaces. The Call-ID was already restricted; tags were not, and a quoted tag may contain spaces. A party with a call of its own could so name another call and remove its media session (it needs that call's Call-ID). Both directions were reproduced against a real SBC.

A second, wider fault found by the security review: the relay is told the Call-ID and tags of a **reply**, which whoever answers chooses, and they were never compared with the request. No unusual character was needed. Reproduced both ways: an answer naming another call removed its media session, and a caller's answer to a re-INVITE redirected another call's audio to the caller's own address. Both need the other call's Call-ID and tags.

## Acceptance Criteria
- A reply whose Call-ID, From tag or (inside a dialog) To tag differ from its request reaches no relay command.
- A call whose From tag has a space or non-printable character is refused with 400.
- A far-side tag with one never reaches a relay command; the call itself is not refused.
- The other call keeps its media session in both cases.

## Work Implemented
- Admission: From tag must be printable ASCII without white space (the rule of the Call-ID). Deliberately looser than the RFC token set, so slightly non-conforming phones are not turned away.
- Far-side tags are checked before each command that holds one; a late-offer session under a bad tag is left to `osbc-reaper`.
- Replies are compared with their request; one that differs is refused: no media, dropped if provisional.
- Four live tests, which failed before.

## Testing Needed
- On a lab SBC: ordinary calls from the phones and trunks in use.

## Security review
Also noted, not changed: a node of a pair running an older version could replicate a dialog with a tag that holds a space; refused calls with such a tag are logged by nothing but their 400.

## Found by the full integration run
The largest allow list no longer loaded: Kamailio's default private memory (8 MB) was only just enough for it, and these checks pushed it over. The private memory is now 32 MB for the service (`PKG_MEMORY`), for the configuration check at apply time, and in the tests.
