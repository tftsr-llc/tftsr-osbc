# i3 logging slice 5b: the osbc-i3log service

## Description

The program that receives the mirrored SIP copies over loopback and delivers them as LogEvents, in the image and installed by the apply.

## Acceptance Criteria

- A marked copy becomes a `CallSignalingMessage` in the spool and reaches every configured Logging Service; a server that is down does not delay another, and its events stay on disk.
- Counts of what arrived and what could not be used, the spool and each server's state are written to a status file (mode 0640) without event content.
- Loopback only, never as root, exit 2 for a mistake in arguments, configuration or files.
- Takes the socket from a socket unit; without one it does not start unless `-no-socket-unit` (lab).
- The TLS client key is read with the checks of the signing key.

## Work Implemented

`internal/i3log/service`, `cmd/osbc-i3log`; the renderer's configuration file for the service; deploy targets (group `osbc-i3log`); the apply helper treats it and the LoST sidecar alike (set up before the signalling restart, restarted alone, stopped with its section, undone on failure); units, socket, firewall guard, set-up script, user and image; unit tests. Nothing sends it copies yet.

## Security review

Three findings, fixed with tests: the daemon bound the port itself when no socket unit handed it over (another local user could take it), the TLS client key was read without permission checks, and a datagram read at shutdown was discarded.

Review of the packaging and apply: queued copies were thrown away at each restart (now read first), the longest apply could be killed part way through its rollback (limits raised: helper 900 s), two rollback paths left or restarted the wrong sidecar, an apply could succeed with the service dead, and the unit could reach other loopback services. Fixed; one low finding (guard after an nftables restart with the service failed) is documented.

## Testing Needed

A built image under systemd (units, socket, guard, apply), and live tests with the signalling side (slice 5c).
