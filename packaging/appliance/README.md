# Appliance disk (qcow2)

The product image (`packaging/sbc/Containerfile`, built as `osbc-sbc:dev`) booted as an operating system: a bootable x86_64 disk for
SeaBIOS, virtio-scsi and virtio-net, with the serial console on ttyS0. The disk is written from the file system of the product image;
the product's installation steps are not repeated.

## Files

- `Containerfile`: the boot layer on top of the product image (kernel, GRUB, dracut, sshd, cloud-init, growpart, guest agent, the
  appliance manifest).
- `build.sh`: writes the disk (GPT, BIOS boot partition, xfs root labelled `osbc-root`), installs GRUB, sets SELinux labels, converts
  to qcow2, and writes the outputs listed below.
- `check-appliance.sh`: checks a root file system, and a disk when given. Run before and after the disk is written; `sh check-appliance.sh ROOT [DISK]`.
- `dracut-osbc-appliance.conf`, `grub-osbc-appliance.cfg.in`, `fstab-osbc-appliance`, `sshd-00-osbc-appliance.conf`,
  `cloud-init-osbc-appliance.cfg`: the configuration the layer installs.

## Build

```sh
make sbc-image                                  # the product image (Docker); packaging/rtpengine/out must hold the current RPM
sudo CONTAINER_ENGINE=docker sh packaging/appliance/build.sh
```

Needs root on a Linux x86_64 host (namespaces, loop devices, chroot); it cannot run on macOS. The tools it checks for include `zstd`, `cpio`,
`xz`, `gzip` and `ssh-keygen` (the check reads a zstd-compressed initramfs). The labels are set through the SELinux
policy the build host has loaded, so the host's `selinux-policy-targeted` must be the image's version: `build.sh` stops when they
differ (`dnf update selinux-policy selinux-policy-targeted` on the host).

Environment: `PRODUCT_IMAGE` (default `osbc-sbc:dev`), `CONTAINER_ENGINE` (default `docker`), `DISK_SIZE` (virtual size, default `8G`),
`OUT_DIR` (default `packaging/appliance/out`), `IMAGE_NAME` (base name of the outputs, default `osbc-appliance`).

`build.sh` runs in a private mount namespace, refuses a symbolic link in `OUT_DIR` or among its outputs, and removes its work
directory only when nothing is mounted under it. A failed cleanup fails the build.

Outputs in `OUT_DIR`:

- `IMAGE_NAME.qcow2`: the disk;
- `IMAGE_NAME.qcow2.sha256`: its checksum (`sha256sum -c IMAGE_NAME.qcow2.sha256`);
- `IMAGE_NAME.packages.txt`: every package of the image (`rpm -qa`, sorted);
- `IMAGE_NAME.kernel`: the kernel version the boot entry names.

The same two files are also inside the image, at `/etc/osbc-appliance-packages.txt` and `/etc/osbc-appliance-kernel`.

Check a tree without writing a disk with `sudo sh packaging/appliance/check-appliance.sh ROOT`. It needs root (it chroots into the tree and
binds `/dev` for the sshd query), and it re-executes itself in a private mount namespace, so its bind mounts stay out of the host's mount table.

## Proxmox

- Firmware: SeaBIOS (the VM default). The disk boots through a BIOS boot partition; there is no EFI partition.
- Disk: the qcow2 on a virtio-scsi controller (`scsi0`, VirtIO SCSI). Network: VirtIO. OS type: `l26`.
- Serial: add a serial port (`serial0`) and use it as the console.
- Cloud-init: attach the cloud-init drive (ide2 or scsi1; it is read by label). Set `ciuser` (the default user is `osbcadmin`) and the
  SSH keys. **Set `ciupgrade 0`**: Proxmox asks cloud-init to run a package upgrade on the first boot by default, and the appliance
  must not upgrade packages on its own (the kernel and GRUB are excluded in dnf as well, but the other packages must not move
  unannounced either).
- The first boot grows the root file system to the disk size and creates the machine id and SSH host keys.

## Notes

- The default user is `osbcadmin`, with key login only and passwordless sudo (cloud-init's default for cloud images).
- SELinux is enforcing (targeted). The disk is labelled from the image's policy; the checks confirm it.
- The disk carries no host identity or secret: an empty machine id, no SSH host keys, the root account locked, no authorized keys,
  no password in the shadow files.
- A kernel or GRUB update is an image rebuild: dnf excludes `kernel*` and `grub2*`, and `build.sh` writes the boot entry for the one
  kernel installed.
- Nothing is listening at first boot except sshd. The product's firewall rules are written by the product when it is configured.

## Known limitations

- The outputs are not signed. Checksums only detect corruption, not a substituted disk. Signing belongs with the release process.
- Every import of the same disk shares its disk, partition and file-system UUIDs. Two appliances on one storage pool must be given
  new UUIDs before they boot (`xfs_admin -U generate` on the root partition, and `sgdisk -G` on the disk) or they must not share
  a pool.
