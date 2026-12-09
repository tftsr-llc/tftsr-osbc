# Optional log drive and a sealed journal

## Description
Retention of the journal was limited by the 8 GB root disk (1 GB of journal, 30 days), and the journal could be changed by root without a trace. A 911 deployment may need to keep logs longer and to show they were not altered.

## Acceptance Criteria
- A drive added to the VM can hold the journal, with the retention set by the drive's size, without rebuilding the image.
- A machine without that drive works as before.
- The command that prepares the drive never touches a drive that holds anything.
- The journal is sealed; a verification key is made at first boot for the operator to take away.

## Work Implemented
`osbc-logdisk DEVICE` (whole disks only; refuses non-blank, partitioned, mounted, the root disk, a second log drive; formats xfs; moves the journal and removes the old files with the old sealing state), the fstab entry is made by osbc-logdisk (UUID, `nofail,nosuid,nodev,noexec`, SELinux `context=`), not shipped: a static entry for a missing drive made the journal flush fail at boot (found by the security review and confirmed on the lab: the journal stayed in memory), `osbc-journal-sizing.service` (90% of the drive, 5% free, no age limit, from a runtime drop-in), `Seal=yes` and `osbc-journal-seal.service` (makes the key once, leaves the verification key in /root for the operator). Tests with fake commands for every refusal and for the sizing and sealing scripts. Proven live on the lab: blank disk added, `osbc-logdisk`, reboot (mounted by label, sizing applied, relay and Kamailio up), `journalctl --verify` with the key passes, a second run is refused.

## Testing Needed
`make integration`; an image build (CI `appliance` job); a first boot of the new image: key made, journal on disk; a log drive added to a fresh VM.
