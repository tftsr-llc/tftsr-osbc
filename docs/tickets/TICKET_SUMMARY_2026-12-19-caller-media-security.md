# Caller leg media security

## Description
SDES puts SRTP keys in the SDP. A caller's keys over UDP or TCP signalling are readable on the wire, and the SBC could also write keys of its own toward a caller or trunk on a clear transport.

## Acceptance Criteria
- An SDP from the caller's side with a key line over a transport other than TLS/WSS is refused (first INVITE, later requests, ACK, the caller's answers to the trunk).
- The check fails closed (a run that does not happen refuses), reads the body as bytes, and matches a=crypto, a=key-mgmt and k= lines.
- Toward a caller that is not on TLS, and toward a UDP/TCP trunk with media_security left out, the SBC offers and answers plain RTP only.
- Over TLS an SRTP caller still works.

## Work Implemented
- `osbc_keys` in the egress script; checks in route[RELAY] and the reply route; `cplain` dialog variable adds `transport-protocol=RTP/AVP` toward a clear caller; `mediaFlags` gives plain RTP for a UDP/TCP trunk with no media_security.
- Security review findings fixed: late offer keys toward a clear caller, trunk on clear transport, fail-open default, UTF-8 regex error, other key formats.

## Testing Needed
- Unit: render pins (tls_test.go, codecs_test.go).
- Live: SRTP offer over UDP refused (488, nothing to the trunk); TLS caller with SRTP routed with plain RTP to a UDP trunk; late offer from a UDP caller to an SRTP trunk answered plain and the call stands.
