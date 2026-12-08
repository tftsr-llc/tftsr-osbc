# Bootable SBC appliance disk (qcow2)

## Description
A production SBC boots from its own image as the operating system. This adds `packaging/appliance/`, which turns the
product image into a bootable x86_64 qcow2 for KVM/Proxmox (ROADMAP M5, the qcow2 part; the installer ISO is not done).

## Acceptance Criteria
- Boots with SeaBIOS, virtio-scsi, virtio-net and a serial console.
- Runs the product's own units, sysctl and module settings with SELinux enforcing.
- No host identity, key or password on the disk; first-boot address and SSH key come from cloud-init.
- Written from the product image: the product's installation steps are not repeated.

## Work Implemented
- `build.sh` (private mount namespace, writes the disk, checksum and package list), `Containerfile` (boot layer),
  `check-appliance.sh` (checks the tree and the written disk), boot, sshd and cloud-init settings, README.
- Kernel and GRUB are excluded from package upgrades on the appliance: a new kernel is a new image.

## Testing Done
- Disk checks pass on the built disk; shellcheck clean.
- Booted on Proxmox 9: cloud-init done, SELinux enforcing with no denials, no failed units, key-only SSH, kernel
  settings applied. Two lab SBCs now run from this disk.

## Security review
Three rounds. Fixed: cleanup that could delete the build host's /dev, hidden cleanup failures, writing through links,
upgrades breaking the boot entry, sshd setting order, image tag race, missing package manifest, container markers.
Not done (low): the namespace check does not fail closed if /proc/1/ns/mnt cannot be read.

## Testing Needed / open
- Owner decisions: no host firewall until the network is configured (SSH open on first boot), passwordless sudo for
  the cloud-init user, no GRUB password.
- Image signing; unique file system and partition UUIDs per copy (documented in the README).
- The docker build path (the lab disk was built with podman).
- Start-up behaviour of the product services once configured; upgrade of an appliance in service.
