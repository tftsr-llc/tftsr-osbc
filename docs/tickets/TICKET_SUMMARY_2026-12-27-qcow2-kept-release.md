# The qcow2 disk keeps its release, so that it can be upgraded

## Description
`osbc-upgrade apply` refuses without a verified copy of the release that runs in `/var/lib/osbc-upgrade/previous`. Only the installer of the ISO made it. Nothing did for the
qcow2 disk, which also had no public key of the releases: every node made of it would have refused every upgrade.

## Acceptance Criteria
- A qcow2 disk with a version holds the signed medium of the same build in `previous/`, and the public key, with the ownership and modes of an installed system.
- It is kept by the code of the installer, with the same verification.
- A disk without it, or whose kept packages are not the installed ones, fails the checks of the disk.
- A disk of a release never keeps a test medium, and trusts only the key its builder names (`RELEASE_PUB`, required).
- The disk fails its checks with a second key or an `accepted-sha256` in the kept copy.
- A development build (no version) still builds without a medium.

## Work Implemented
- `osbc-installer keep release|test MEDIUM KEYDIR ROOT`: the installer's `keepRelease`, then the kept copy is opened with the keys of the disk.
- `packaging/appliance/build.sh` takes medium, key and installer from `packaging/iso/out` (`ISO_OUT`), asks for them before anything is built, and keeps the release before
  the checks and the SELinux labels.
- `check-appliance.sh ROOT DISK`: new check of the kept release and the key (presence, owner, modes, the product's packages and the libraries of the media relay, each once and equal to the installed ones).
- The order is now: `make iso`, then `build.sh` (for a release with `RELEASE_PUB=FILE`).
- Docs: UPGRADE.md, packaging/appliance/README.md.

## Testing Needed
- Unit tests are in place; the shell check runs against a made-up tree with a stand-in for `rpm`.
- Run 2026-12-27 on the tree merged with transcoding, with a throwaway key and version 99.99.99: `make iso`, then `build.sh` in an emulated x86_64 Rocky 9 VM. The finished
  qcow2 passes 59 of 59 checks, keeps 13 packages, and boots in qemu (console login with the seeded key). The labels check passed.
- Upgrade from the qcow2, run 2026-12-27 in qemu (emulated): `setup`, then `upgrade apply usb` with a 99.99.100 test ISO as a disc. The node ran 99.99.100 with active
  services after a reboot, and `previous/` held the 99.99.100 release.
- Way back, on a fresh copy of the same node with a fault added to that copy only (`osbc-api` cannot start on 99.99.100): the upgrade rolled back by itself to 99.99.99,
  services active after a reboot, `previous/` and the configuration unchanged.
- Not run: a power loss during an upgrade, an upgrade with calls up, a pair, a release signed with the release key, Proxmox or KVM.
