# Relay logs warnings only, journal kept on disk

## Description
At 6,000 calls the media relay wrote thousands of info lines a second. The appliance journal was in memory (about 150 MB), held about five minutes, discarded over 100,000 messages per 30 seconds and lost everything at a reboot. For a 911 system that is not acceptable.

## Acceptance Criteria
- The relay logs warnings and errors only by default.
- The appliance journal is on disk with a size cap, a free-space floor and a retention limit.
- A first boot of the image has the journal directory.

## Work Implemented
`log-level = 4` in `packaging/rtpengine/rtpengine.conf`. `packaging/appliance/journald-osbc-appliance.conf` (persistent, 1 GB, keep 2 GB free, 30 days, 20,000 messages per 30 s) installed as a journald drop-in by the appliance Containerfile, which also makes `/var/log/journal`. Tests: `packaging/appliance/logging_test.go`. Documented in `docs/CONFIG.md` and `docs/SYSTEM-REQUIREMENTS.md`.

## Testing Needed
`make integration`; a build of the appliance disk and a boot check that `journalctl --disk-usage` shows an on-disk journal after a reboot; a 30-minute hold at 6,000 calls checking the journal's size and that nothing is suppressed.
