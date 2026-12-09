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

## The journal: a log drive, and sealing

The journal is kept on the root disk (1 GB at most, 2 GB of the disk kept free, 30 days). For a longer retention add a drive of its own:

1. Add a disk to the VM (Proxmox: `qm set <vmid> --scsi1 <storage>:<size>`; any size, the journal may use 90% of it).
2. `sudo osbc-logdisk /dev/sdb` (the whole disk, not a partition). It refuses a disk that holds anything (a file system, a partition table, any signature) or has partitions, a mounted one, the disk of the root file system and a second log drive. It formats the blank disk (xfs), moves the journal to it (the files, with the sealing state, are removed from the root disk), adds the entry to `/etc/fstab` by the file system's UUID (`nosuid,nodev,noexec`: a disk somebody else attached is not mounted over the journal because of a label) and mounts it on `/var/log/journal`. The image has no entry of its own: a mount that waits for a drive that is not there fails the journal flush and the journal stays in memory.
3. At every boot `osbc-journal-sizing.service` gives the journal 90% of the drive (with the file count that needs), keeps 5% free and removes nothing because of its age: the oldest entries go only when the space is needed.

To take the drive away: `journalctl --relinquish-var`, `umount /var/log/journal`, remove the line `osbc-logdisk` added from `/etc/fstab` (while it is there and the drive is not, the journal flush fails at every boot). The drive keeps the journal.

**Sealing.** The journal is sealed (forward secure sealing, every 15 minutes): what was written before the last seal cannot be changed or removed inside a file without `journalctl --verify` finding it, even by root, unless the verification key is also known. What was written after the last seal is not protected yet, a file that is deleted whole is not found (a journal of limited size deletes its oldest files by design), and only the journal is covered, not `/var/log/secure` or the audit log. At the first boot `osbc-journal-seal.service` makes the key, once, and leaves the **verification key in `/root/journal-verification-key`: copy it off the machine and delete the file.** Until you do, the unit says so in the journal at every boot, and the sealing protects nothing against someone who is root on the machine. Verify on **another machine**: copy the journal files (`/var/log/journal/<machine id>/*.journal`) there and run `journalctl --verify --file=FILE --verify-key=KEY`. Do not type the key on the appliance: `sudo` would write it in the log it protects, and any local user can read a command line. A copy of a machine made after the first boot has the same key and machine id: make a new machine from the image, not from a copy.

A log drive that is missing or dead at a boot delays that boot by 10 seconds and leaves the journal in memory until the next boot (the journal flush requires the mount); the entry is `nofail`, so the machine comes up. Treat a journal that is not on `/var/log/journal` as an alarm. If the key file was deleted and the log drive is absent at a boot, the next boot makes a new sealing key for the journal of the root disk and leaves it in `/root`.

**Shipping the journal off the machine.** `osbc-logfwd.service` (part of the product image, enabled, inert until `/etc/osbc-logfwd/logship.json` exists) sends the journal to an OpenTelemetry collector as OTLP logs over HTTPS (Elasticsearch/Kibana, Loki): see [docs/MONITORING.md](../../docs/MONITORING.md#shipping-the-journal-opentelemetry-elasticsearchkibana-loki). It runs as the user `osbc-logfwd`, whose only extra group is `systemd-journal` (the group that may read the journal when it is closed to everyone but root), keeps its position in `/var/lib/osbc-logfwd`, and reads the journal wherever it is (the root disk or the log drive). The journal can hold personal data and secrets: send it only to a collector you control. The appliance's own firewall has no output rules; allow the HTTPS egress to the collector in the firewall in front of the machine.
