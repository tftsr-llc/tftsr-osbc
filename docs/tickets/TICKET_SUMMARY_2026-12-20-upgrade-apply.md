# Upgrade run (M5, slice 2)

## Description
The core of the in-place upgrade from a verified mounted ISO: what is checked before anything changes, the order of the steps, and a way back that works from any state, including after a power loss. The host side is injected so every path can be tested; the command and the real host calls are the next slice.

## Acceptance Criteria
- Nothing changes unless the medium is mounted read-only with nodev, nosuid and noexec, is signed, newer and for this host, fits, and a verified copy of the release that runs now exists and equals the installed versions.
- Packages are installed only from a verified copy in a root-only folder, with no other repository, no exclude, no plugin and no scriptlet restarting a service; the installed versions are checked against the copy.
- The configuration is checked with the new binaries before any restart.
- Any failure after the quiesce rolls back by converging to the kept release, and the node is resumed only when healthy; a failed rollback leaves it quiesced with a journal.
- A power loss at any point is recovered (before health: rollback; after: finish and resume); the rotation of the kept release can be finished at any point; a rotated-out signing key does not lock the host out of its way back.
- Every refusal is recorded with a reason code and no paths or command output.

## Work Implemented
- `internal/upgrade/apply.go` (Apply, Recover, rollback, journal, rotation, mount and state-folder checks), `Stage` writes the signed manifest into the copy durably, tests with a fake dnf/rpm host including crash simulations, docs/UPGRADE.md, ROADMAP.

## Testing Needed
- Unit tests (run). Live: real Rocky 9 dnf with a repofrompath repository (gpgcheck setopt, caches, SYSTEMD_OFFLINE, distro-sync back), a power loss during the transaction, in the next slice.
