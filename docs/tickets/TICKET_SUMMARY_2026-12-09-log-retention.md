# Configurable journal retention, and the journal readable by root only

## Description
The age at which the journal drops entries was fixed at 30 days in the image, and `osbc-journal-sizing` switched the age limit off when a log drive was mounted. The owner wants the default to stay 30 days and to be configurable. Rocky 9 also gives the groups `adm` and `wheel` read access to the journal with ACLs, so the administrator (in `wheel`) read it without sudo; the journal is to be readable by root only.

## Acceptance Criteria
- An optional `logging` section with `retention_days` (default 30, 7 to 3650, anything else refused with a clear error; an absent section is 30).
- The section is validated, part of the shared configuration of a pair, exported and imported (`logging` section of the exchange document).
- `osbc-render` and the apply of the management service install `/etc/osbc-journal/retention.conf` (`MaxRetentionSec=<n>day`; the appliance links `/etc/systemd/journald.conf.d/61-osbc-retention.conf` to it), remove it with the section, and journald is restarted to read it (a change of it alone restarts nothing of the signalling).
- `osbc-journal-sizing` no longer sets `MaxRetentionSec`: with a log drive the configured retention applies and the size caps as well.
- The image keeps `MaxRetentionSec=30day` as its baseline.
- The vendor ACLs for `adm` and `wheel` on the journal are gone: an `/etc/tmpfiles.d/systemd.conf` without them, the ACLs removed at the build, none on a fresh log drive. The administrator is in no group that reads the journal and still has sudo.

## Work Implemented
- `internal/config/logging.go` (`Logging`, `Retention()`, validation), the field in `Config` and `Shared`, section `logging` in `internal/configdoc` (golden document regenerated: an optional section is the documented exception).
- `internal/render/journal.go` renders the drop-in; `internal/deploy` installs it (optional target); `osbc-render` says journald must restart; `internal/cfgstore` restarts `systemd-journald.service` after the services came up, never as a reason to restart Kamailio, and a failed restart is logged and does not fail the apply. `packaging/sbc/osbc-apply.service` may write `-/etc/osbc-journal` (optional entry: an apply without a logging section does not need it), made by `osbc-tmpfiles.conf`; it cannot write the drop-ins of journald.
- `packaging/appliance`: `osbc-journal-sizing` without the age limit; `tmpfiles-systemd-osbc-appliance.conf` (the vendor file of systemd 252-79.el9_9.1 without its six `a+` lines) installed as `/etc/tmpfiles.d/systemd.conf`; `acl` installed and `setfacl -R -b` on `/var/log/journal` and `/run/log/journal` at the build (guarded); `osbc-logdisk` removes ACLs after the copy.
- Docs: `docs/CONFIG.md`, `docs/SYSTEM-REQUIREMENTS.md`, `docs/API.md`, `docs/OPERATIONS.md`, `packaging/appliance/README.md`.
- Verified in a `rockylinux:9` container: the vendor tmpfiles file (the six `a+` lines), and that cloud-init merged with `cloud-init-osbc-appliance.cfg` gives the default user `groups: [wheel]` only (list replaced, the distribution's `adm, systemd-journal` gone).

## Testing Needed
- Build the appliance image and boot it: `getfacl /var/log/journal /var/log/journal/*` has no `adm` or `wheel` entry, after a reboot too (tmpfiles runs at boot); `journalctl` as `osbcadmin` without sudo is refused, `sudo journalctl` works; `id osbcadmin` shows `wheel` only.
- Apply `{"logging":{"retention_days":7}}` through the API: the drop-in appears, `systemd-analyze cat-config systemd/journald.conf` shows `MaxRetentionSec=7day`, journald restarted once, Kamailio and the relay not restarted; remove the section: 30 days again.
- With a log drive (`osbc-logdisk`): the runtime drop-in has no `MaxRetentionSec` and the configured value applies; a fresh drive has no ACL.
- Calls in progress are unaffected by the journald restart.

## Security review follow-up
- Floor of `retention_days` is 7 (lowering it deletes older entries at the journald restart, and sealing cannot show it). The audit record of a commit or rollback that changes it carries `retention_days` as `old->new` (`internal/api/configroutes.go`; the record had only `changed_lines`, no section diff). Docs say plainly that lowering deletes and that the journal should be shipped off the machine.
- The helper writes `/etc/osbc-journal` only. The appliance links the journald drop-in to `/etc/osbc-journal/retention.conf`. Verified in a `rockylinux:9` container with systemd 252: `systemd-analyze cat-config systemd/journald.conf` follows the link when the file exists and shows nothing, with no error, when it does not.
- `osbc-journal-seal.service` (every boot, before its early exits) reads the effective configuration and warns in the journal if `Seal=yes` or `Storage=persistent` is missing; it does not fail the unit.
- `osbc-journal-acl.service` (Before `systemd-journal-flush.service` and `sysinit.target`, After `local-fs.target`, enabled) runs `setfacl -R -b` on `/var/log/journal` and `/run/log/journal`, guarded against a missing directory, a missing `setfacl` and a failure; `check-appliance.sh` checks the sealed/on-disk drop-in, the link, no `adm`/`wheel` ACL (tmpfiles file, and `getfacl` when available) and the enabled unit.
- Testing needed in addition: boot the image and read `journalctl -u osbc-journal-acl -u osbc-journal-seal` (no warnings); `systemd-analyze verify` of the new unit and that the boot has no ordering cycle; add a drop-in with `Seal=no` and see the warning; lower the retention through the API and see the audit record.
