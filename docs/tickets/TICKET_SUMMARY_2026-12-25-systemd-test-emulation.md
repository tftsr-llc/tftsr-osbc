# The systemd test passes on an emulated host

## Description
`TestTheManagementServiceRunsUnderSystemdFromTheImage` failed on an ARM Mac
running the x86_64 image: `osbc-api` died at start with SIGTRAP. It passed on
an x86_64 host with the identical image, so the product was not at fault. The
cause is `ProcSubset=pid`: the emulator reads parts of `/proc` that it hides.

## Acceptance Criteria
- The test passes on the emulated host.
- On an x86_64 host the units are tested exactly as shipped.
- No shipped unit changes.

## Work Implemented
- The test compares the Docker host's processor with the image's; only when
  they differ it adds `ProcSubset=all` inside its own container.
- `docs/TESTING.md` says so.

## Testing Needed
- Done: the test on the emulated host and on an x86_64 host.
- On an emulated host `ProcSubset=pid` is not tested; run on x86_64 for that.
