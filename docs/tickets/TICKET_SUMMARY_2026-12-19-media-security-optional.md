# media_security optional

## Description

A trunk's `media_security` can be `optional`: the SBC offers SRTP (SDES) like `required`, and accepts either an SRTP answer or a plain RTP answer. Until now only `off` and `required` existed.

## Acceptance Criteria

- `optional` is valid only on a `tls` trunk (the keys travel in the SDP).
- The offer toward the trunk is the same as for `required`.
- An answer with SRTP (offered suite, keys, protection on) or with plain `RTP/AVP` and no key or fingerprint line is accepted; anything in between is refused and the call is ended.
- The trunk's own re-INVITE or UPDATE may be plain or SRTP.
- `required` and `off` behave as before.

## Work Implemented

- Config validation, the offer flags with a marker the script reads, `plainOK` in the egress script, the answer check and the trunk-offer check in the Kamailio script.
- CONFIG.md and ROADMAP.md (the stale note that a refused `required` answer leaves the call up is removed: it ends on both sides, already live-tested).

## Testing Needed

- Unit: `go test ./internal/config ./internal/render`.
- Live: `go test -tags integration -run "MediaSecurity" ./internal/render`, then the full suite.
