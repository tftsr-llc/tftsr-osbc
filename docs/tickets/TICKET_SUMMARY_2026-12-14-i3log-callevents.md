# i3 logging slice 5d: CallStart and CallEnd

## Description
The Logging Service gets an event when the SBC starts handling an emergency or test call and when it ends.

## Acceptance Criteria
- One CallStart and one CallEnd a call, with the call's identifiers and SIP Call-ID, for a call that is answered and hung up for one the trunk refuses and for one the caller cancels.

## Work Implemented
The signalling script marks the start and end (`internal/render/i3script.go`), the decoder turns the marks into events (`internal/i3log/capture`), unit and live tests, `docs/I3-LOGGING.md`.

Security review: a call refused after admission had a start and no end; a peer's BYE after the SBC's own gave two ends; SBC-made BYEs could give none; an oversized INVITE lost its start. Fixed; the first two with live tests that failed first.

## Testing Needed
A call ended by the dialog's timeout, and an HA failover in mid call, on a built appliance with a Logging Service.
