# Installer ISO

## Description

An SBC could be installed only as a VM, from the qcow2 image. The owner decided on 2026-12-23 that the ISO has an installer of its own: a guided set of questions on the console, for machines with BIOS or UEFI. The same ISO is the upgrade medium of a release.

## Acceptance Criteria

- The ISO starts on BIOS and on UEFI and installs without a network.
- Nothing is changed before the operator has seen a summary and typed the name of the disk; the disk is checked again right before it is erased.
- The new system runs the same image as the qcow2, with SELinux enforcing, and its first configuration is live after the first start.
- The first upgrade has a way back.
- A damaged or unsigned medium is refused before the disk is touched, and a failed installation leaves nothing that starts.
- No password is in an argument, a log or a file.

## Work Implemented

- `internal/installer`, `cmd/osbc-installer`: the questions, the disks and network ports, and the installation.
- `packaging/iso`: the live system, the boot menu, the ISO and `make iso`.
- `osbc-firstboot.service` and `osbc-api first-config`: the first configuration goes through the root helper into the history and the audit log.
- `hostnet.WriteFirst`: the network files of the installer are recorded as the SBC's own.
- The appliance (qcow2 too): firmware of network cards, UEFI GRUB, no automatic DHCP on a port that is not configured, no random seed of the build.
- A new RPM snapshot (500 packages) with the tools of the ISO.
- After the security review: disks are told apart by serial number, and arrays and multipath disks are recognised; the firewall rules are there from the first start; ports are switched on to read their link; the boot loader is written last; the live system uses only the medium it was started from. After a failure only the disk that was chosen is cleared, and the operator is told when it could not be.
- A disk that reports a write error after the copy is noticed (found with an injected error: the installer had called such an installation finished).
- The package `osbc` is the same in every build of the same sources.
- `docs/INSTALL.md`.

## Testing Needed

- Done in QEMU, on BIOS and UEFI: an installation on a disk with a write error (reported, and the disk does not start afterwards).
- Done in QEMU, on BIOS and UEFI: a complete installation over the serial line, the first start, an upgrade to a newer release, and a broken release that is rolled back from the kept packages.
- Open: a physical server (RAID controller, real network cards, a USB stick, the screen instead of the serial line), bonds and VLANs, a pair made of two installed nodes, and a medium signed by the release key.
