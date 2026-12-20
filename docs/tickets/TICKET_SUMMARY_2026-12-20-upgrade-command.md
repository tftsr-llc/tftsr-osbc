# Upgrade command and host side (M5, slice 3)

## Description
Makes the upgrade run usable on a real SBC: the command, the real host calls behind each step, recovery at boot, and packaging in the image.

## Acceptance Criteria
- `osbc-upgrade apply` and `recover` run only as root; only listed programs run, by absolute path, with a clean environment, a time limit and an output limit; dnf only as `env SYSTEMD_OFFLINE=1 dnf`.
- One upgrade at a time (flock); calls that do not end stop the upgrade unless the operator asked to drop them; an unknown number of calls is never none.
- The configuration is saved, restored whole, and rendered by the installed release; the new release's rendering is checked with `kamailio -c` before any restart.
- Restart and health cover the SBC's own services only (strict names); a failed service or a silent control socket is unhealthy.
- An upgrade that did not end is recovered at boot, and only then.
- Every event is one clean journal line.

## Work Implemented
- `internal/upgrade/host.go` (ExecRun, FlockFile, mounts, free space, SaveTree/RestoreTree, DrainCalls), `internal/cfgstore/running.go`, `cmd/osbc-upgrade` (env.go, apply/recover), `osbc-upgrade-recover.service`, tmpfiles, Containerfile and appliance check, docs/UPGRADE.md, ROADMAP.

## Testing Needed
- Unit tests (run), including the packaging test. Live on the lab pair after the image carries the tool: the full upgrade and rollback on real dnf, a power loss during the transaction, the pair order.
