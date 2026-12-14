# i3 logging slice 5b (first part): the osbc-i3log service

## Description

The program that receives the mirrored SIP copies over loopback and delivers them as LogEvents. Packaging and apply wiring follow in their own change.

## Acceptance Criteria

- A marked copy becomes a `CallSignalingMessage` in the spool and reaches every configured Logging Service; a server that is down does not delay another, and its events stay on disk.
- Counts of what arrived and what could not be used, the spool and each server's state are written to a status file (mode 0640) without event content.
- Loopback only, never as root, exit 2 for a mistake in arguments, configuration or files.
- Takes a socket from a socket unit, or binds it.

## Work Implemented

`internal/i3log/service`, `cmd/osbc-i3log`, unit tests, `docs/I3-LOGGING.md`. Not in the image and not started by anything yet.

## Testing Needed

Unit (image, unit, firewall guard) and live tests with the signalling side (slices 5b second part and 5c).
