# The applier writes the HA service's file and runs the service (M4)

## Description
When a configuration with an `ha` section goes live, the helper that applies it (root) writes the file the HA service reads (`/etc/osbc-ha-runtime/runtime.json`, made from the validated configuration) and starts the service; when the file changes it restarts it; when the section goes it removes the file and stops and disables the service (a planned stop: the active node hands over).

## Acceptance Criteria
- The file is the runtime of the node (`ha.RuntimeFrom` then `Marshal`), mode 0644, owned by the applier, replaced whole (temporary file, sync, rename); the same configuration writes nothing and calls nothing; a change that is not in the section leaves the service alone.
- First time: `systemctl enable --now osbc-ha.service`; a change: `enable` (idempotent) then `restart`; no section: remove the file, `disable --now`.
- Nothing is written when `/etc/osbc-ha` is not a real folder (not an SBC image, not made yet, or a link); a file that is a link or not a regular file is left alone and nothing is called.
- A service that does not start does not fail the apply or take the configuration back: the signalling makes a configuration live, and a service that is not running is the alarm `ha.status.unknown`. The failure is logged.
- It runs only after the configuration is live (the license check for the `ha` feature is the render's, before).

## Work Implemented
`internal/cfgstore/ha_apply.go` (`syncHA`, `haService`, the file read and write) and the `HAService` field of `SystemApplier`, called from `apply` after a successful apply. Tests first: the whole lifecycle, a service that fails, no folder, a link.

## Testing Needed
Security review (root writes into a folder the service's user owns). The live failover test shows the whole path from a committed configuration to a running pair. Note: the key of the pair must be in `/etc/osbc-ha/key` before the section is committed (`osbc-ha genkey`, run as the service's user; the pairing tooling that copies it to the peer is open).

## Security review (round 1)
Found and fixed: (1) the applier, which is root, wrote into `/etc/osbc-ha`, a folder the unprivileged service owns: no way to make root write or delete elsewhere was found (the folder is an entry of root's `/etc`), but the service's user could swap the file for a FIFO between the check and the open and hang the applier, or plant a directory that blocks every sync; the file is now in a folder of root's (`/etc/osbc-ha-runtime`, root:osbc-ha, 0750, made by tmpfiles; the key and the credentials stay in the service's own `/etc/osbc-ha`), and it is read opened without following a link and without waiting for a writer, then checked as the open file; (2) the unit `osbc-apply.service` could not write the folder (`ProtectSystem=strict`: `ReadWritePaths`), so in production the file was never written and the apply still reported success: added, with a test of the unit and the tmpfiles line; (3) an enable that failed was never tried again, and a disable that failed left a service running with no file: the service is made sure of on every apply (`enable --now` is idempotent) and restarted only when the file changed; the service is stopped before the file goes, and a stop that failed keeps the file so that the next apply tries again.
Noted: every change of the section restarts the service, and on the active node a restart is a hand-over; the service is started while a network change waits for its confirmation (a revert restarts it again); with the entitlement gone a re-apply fails in the render and leaves the service as it is.
