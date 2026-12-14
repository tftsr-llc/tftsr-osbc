# i3 logging slice 5c: the signalling service copies emergency calls to the logging service

## Description
Every SIP message of an emergency call or a test call is sent, whole, from the signalling service to `osbc-i3log` over loopback, filed under the call's NENA identifiers. Found on the way: capture feeds never received the replies the SBC sends.

## Acceptance Criteria
- A whole emergency or test call gives a copy of every request and reply, received and sent, each under the same identifiers and Call-ID.
- A message larger than a capture feed's limit is copied whole.
- A call that is not an emergency call gives no copy.
- No feed can reach the service's port; a HEP 2 feed is refused beside i3 logging.
- A capture feed receives the replies the SBC sends.

## Work Implemented
`internal/render/i3script.go`, hooks in the script template, the two configuration rules, `onsend_route_reply` for feeds and i3 logging, a probe scenario that runs a whole call and decodes the copies, unit and live tests, `docs/I3-LOGGING.md`, `docs/CAPTURE.md`. The test harness for feeds no longer reads a half-written line.

Security review: the per-call rate limit never applied; anyone who knew a Call-ID could file messages under that call; entries named by the raw Call-ID and made before admission could fill shared memory. All fixed, each with a live test that failed first except the memory bound (a script check). One finding is accepted and documented: with a password feed, the password also goes in the loopback copies to osbc-i3log (refusing the combination would break configurations in use).

## Testing Needed
CallStart and CallEnd events (next slice). A built appliance posting to a Logging Service. Behaviour after an HA failover in mid call.
