# Appliance disk (qcow2)

The product image (`packaging/sbc/Containerfile`, built as `osbc-sbc:dev`) booted as an operating system: a bootable x86_64 disk for
SeaBIOS, virtio-scsi and virtio-net, with the serial console on ttyS0. The disk is written from the file system of the product image;
the product's installation steps are not repeated.

## Files

- `Containerfile`: the boot layer on top of the product image (kernel, GRUB, dracut, sshd, the reader of the first-start drive, growpart, guest agent, the
  appliance manifest).
- `build.sh`: writes the disk (GPT, BIOS boot partition, xfs root labelled `osbc-root`), installs GRUB, sets SELinux labels, converts
  to qcow2, and writes the outputs listed below.
- `check-appliance.sh`: checks a root file system, and a disk when given. Run before and after the disk is written; `sh check-appliance.sh ROOT [DISK]`.
- `dracut-osbc-appliance.conf`, `grub-osbc-appliance.cfg.in`, `fstab-osbc-appliance`, `sshd-00-osbc-appliance.conf`,
  `osbc-seed.service`, `osbc-grow-root`: the configuration the layer installs.

## Build

```sh
make sbc-image                                  # the product image (Docker); packaging/rtpengine/out must hold the current RPM
sudo CONTAINER_ENGINE=docker sh packaging/appliance/build.sh
```

A disk with a version (a release, or a test build made with `OSBC_VERSION`) keeps its own signed release in `/var/lib/osbc-upgrade/previous` and the public key in
`/etc/osbc/upgrade-keys`: without them every upgrade of a node made of it is refused ([UPGRADE.md](../../docs/UPGRADE.md)). So the ISO is made first, and the disk from
the same build:

```sh
make iso OSBC_VERSION=X.Y.Z OSBC_RELEASE_DATE=YYYY-MM-DD OSBC_MIN_FROM=X.Y.Z RELEASE_PUB=FILE SIGN_VAULT_KEY=MOUNT/KEY   # or SIGN_KEY=FILE: a test medium
sudo CONTAINER_ENGINE=docker RELEASE_PUB=FILE sh packaging/appliance/build.sh
```

`build.sh` takes the signed medium, the public key and `osbc-installer` from `packaging/iso/out` (`ISO_OUT`), keeps the release with the code of the installer, and stops
when the medium is not there, is not signed by that key, is a test medium for a disk of a release, or does not hold the packages that are installed in the disk. A
development build (no version) keeps none and needs no medium: it is never upgraded.

A disk of a release also needs `RELEASE_PUB`, the public key given to `make iso` (on the command line of `sudo`, which drops the environment): `build.sh` stops
before anything is built when it is not set or is not byte for byte the `release.pub` in `ISO_OUT`. A test build does not need it. The checks of the disk refuse a
second key, a kept copy with `accepted-sha256` (its signature would not be checked) and a test medium in a release.

Needs root on a Linux x86_64 host (namespaces, loop devices, chroot); it cannot run on macOS. The tools it checks for include `zstd`, `cpio`,
`xz`, `gzip` and `ssh-keygen` (the check reads a zstd-compressed initramfs). The labels are set through the SELinux
policy the build host has loaded, so the host's `selinux-policy-targeted` must be the image's version: `build.sh` stops when they
differ (`dnf update selinux-policy selinux-policy-targeted` on the host).

Environment: `PRODUCT_IMAGE` (default `osbc-sbc:dev`), `CONTAINER_ENGINE` (default `docker`), `DISK_SIZE` (virtual size, default `8G`),
`OUT_DIR` (default `packaging/appliance/out`), `ISO_OUT` (default `packaging/iso/out`), `IMAGE_NAME` (base name of the outputs, default `osbc-appliance`). The name gets `-test` at its end unless the product image is a release (built with `OSBC_VERSION`, and not as a test medium).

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
- First start: attach the cloud-init drive (ide2 or scsi1; it is read by its label `cidata`). The SBC takes **the host name, the address, the name servers and the SSH keys** of
  `osbcadmin` from it, once, and nothing else: `ciuser`, `cipassword`, `ciupgrade` and custom user data are ignored. cloud-init itself is not in the image, because it runs any
  command and makes any user that such a drive names, as root. Then log in with the key and type `setup` ([docs/CONSOLE.md](../../docs/CONSOLE.md)).
- The first boot grows the root file system to the disk size and creates the machine id and SSH host keys.

## Notes

- The one login is `osbcadmin`, over SSH with a key only. It gets the console of the SBC: no shell, no sudo, no root ([docs/CONSOLE.md](../../docs/CONSOLE.md)). The image has neither `sudo` nor `cloud-init`.
- **A test image** has root access, for the tests of this project and lab nodes: `OSBC_TEST_ACCESS=1` for `build.sh`, `make appliance-image` or `make iso`. Root logs in over SSH with the keys of `osbcadmin`. Its name ends in `-test`, the login and `show status` say what it is, `check-appliance.sh` refuses it unless the caller says that it is one, and the ISO build refuses to sign it with the release key. It must never carry real calls. `make` and the ISO build treat it as a test release too (`OSBC_TEST_RELEASE=1`): it may carry the keys of development, and the manifest of its medium says `-test`.
- SELinux is enforcing (targeted). The disk is labelled from the image's policy; the checks confirm it.
- The disk carries no host identity or secret: an empty machine id, no SSH host keys, the root account locked, no authorized keys,
  no password in the shadow files.
- A kernel or GRUB update is an image rebuild: dnf excludes `kernel*` and `grub2*`, and `build.sh` writes the boot entry for the one
  kernel installed.
- Nothing is listening at first boot except sshd. The product's firewall rules are written by the product when it is configured.

## Known limitations

- `osbc-apply` runs as uid 0 (root) with the address family `AF_UNIX`, so that it can ask systemd to restart services. Its sandbox (no capability, `ProtectSystem=strict`, a short list of writable directories) is **not a boundary against a hostile helper**: a root process that can talk to systemd can ask it for a transient unit and run anything. The design of the log retention (the helper writes a number, a separate unit makes the drop-in, `99-osbc-enforce.conf` and `osbc-journal-check`) protects against bugs and mistakes in the helper and in what it is given, not against a helper that is itself taken over. A compromise of `osbc-apply` is a compromise of the machine.

- The outputs are not signed. Checksums only detect corruption, not a substituted disk. Signing belongs with the release process.
- Every import of the same disk shares its disk, partition and file-system UUIDs. Two appliances on one storage pool must be given
  new UUIDs before they boot (`xfs_admin -U generate` on the root partition, and `sgdisk -G` on the disk) or they must not share
  a pool.

## The journal: a log drive, and sealing

**Who reads it.** Only root, and so nobody directly: the console shows the logs of the services (`show logs`). Rocky 9's `/usr/lib/tmpfiles.d/systemd.conf` (systemd 252) gives the groups `adm` and `wheel` read access to `/var/log/journal` and `/run/log/journal` with ACLs, which would let a member of those groups read it. The image installs `/etc/tmpfiles.d/systemd.conf` (`tmpfiles-systemd-osbc-appliance.conf`), the vendor's file without those six `a+` lines (compare it with the vendor's when the base image moves to a new systemd), and removes the ACLs that are there at the build (`setfacl -R -b`) and at every boot (`osbc-journal-acl.service`, after the journal directory is mounted and before the journal is flushed; it never fails the boot). `osbc-logdisk` makes the drive `root:systemd-journal` 2755 and removes any ACL a copy brought. The group `systemd-journal` stays (journald needs it) and **membership of it reads the journal**: nobody is added, and `osbcadmin` is in no group but its own. `getfacl /var/log/journal` shows no `adm` or `wheel` entry on a built machine.

The journal is kept on the root disk (1 GB at most, 2 GB of the disk kept free, 30 days by default). How old an entry may get is the configuration's `logging.retention_days` (7 to 3650, `docs/CONFIG.md`; `osbc-render` writes the number to `/etc/osbc-journal/retention_days` and `osbc-journal-retention.service` makes `/etc/systemd/journald.conf.d/61-osbc-retention.conf` from it and restarts journald: lowering it deletes the older entries then, and sealing does not show that). Whichever limit is reached first, the age or the size, removes the oldest entries, so a retention of a year needs the space for a year: add a drive of its own:

1. Add a disk to the VM (Proxmox: `qm set <vmid> --scsi1 <storage>:<size>`; any size, the journal may use 90% of it).
2. In the console: `logdisk list`, then `logdisk use sdb` (the whole disk, not a partition). It refuses a disk that holds anything (a file system, a partition table, any signature) or has partitions, a mounted one, the disk of the root file system and a second log drive. It formats the blank disk (xfs), moves the journal to it (the files, with the sealing state, are removed from the root disk), adds the entry to `/etc/fstab` by the file system's UUID (`nosuid,nodev,noexec`: a disk somebody else attached is not mounted over the journal because of a label) and mounts it on `/var/log/journal`. The image has no entry of its own: a mount that waits for a drive that is not there fails the journal flush and the journal stays in memory.
3. At every boot `osbc-journal-sizing.service` gives the journal 90% of the drive (with the file count that needs) and keeps 5% free. It sets no age limit: the configured `logging.retention_days` applies (30 days by default), and the oldest entries go when the age or the space is reached first.

A drive cannot be taken away again in the console: without it the journal stays in memory from the next boot on. Install the node again to go back to the root disk. The drive keeps the journal.

**The configuration is checked after every start of journald.** `99-osbc-enforce.conf` (`Seal=yes`, `Storage=persistent`) is the last drop-in by name and so has the last word. `osbc-journal-check` (`ExecStartPost` of a drop-in of `systemd-journald.service`, so at every boot and after every restart) reads `systemd-analyze cat-config systemd/journald.conf` as journald does (only `[Journal]`, spaces around the sign, the last assignment wins, comments are none, yes/true/on/1) and says `WARNING` in the journal when the effective configuration lacks `Seal=yes` or `Storage=persistent`. `check-appliance.sh` checks the image for the same, for the retention unit, for ACLs and for the unit that removes them.

**Sealing.** The journal is sealed (forward secure sealing, every 15 minutes): what was written before the last seal cannot be changed or removed inside a file without `journalctl --verify` finding it, even by root, unless the verification key is also known. What was written after the last seal is not protected yet, a file that is deleted whole is not found (a journal of limited size deletes its oldest files by design), and only the journal is covered, not `/var/log/secure` or the audit log. At the first boot `osbc-journal-seal.service` makes the key, once, and leaves the **verification key on the machine: write it down elsewhere (`logdisk key show`) and delete it (`logdisk key delete`).** Until you do, the unit says so in the journal at every boot, and the sealing protects nothing against someone who is root on the machine. Verify on **another machine**, with the log drive attached there (or the disk of the node): `journalctl --verify --file=FILE --verify-key=KEY` for the files in `<machine id>/*.journal`. A copy of a machine made after the first boot has the same key and machine id: make a new machine from the image, not from a copy.

A log drive that is missing or dead at a boot delays that boot by 10 seconds and leaves the journal in memory until the next boot (the journal flush requires the mount); the entry is `nofail`, so the machine comes up. Treat a journal that is not on `/var/log/journal` as an alarm. If the key file was deleted and the log drive is absent at a boot, the next boot makes a new sealing key for the journal of the root disk and leaves it in `/root`.

**Shipping the journal off the machine.** `osbc-logfwd.service` (part of the product image, enabled, inert until `/etc/osbc-logfwd/logship.json` exists) sends the journal to an OpenTelemetry collector as OTLP logs over HTTPS (Elasticsearch/Kibana, Loki): see [docs/MONITORING.md](../../docs/MONITORING.md#shipping-the-journal-opentelemetry-elasticsearchkibana-loki). It runs as the user `osbc-logfwd`, whose only extra group is `systemd-journal` (the group that may read the journal when it is closed to everyone but root), keeps its position in `/var/lib/osbc-logfwd`, and reads the journal wherever it is (the root disk or the log drive). The journal can hold personal data and secrets: send it only to a collector you control. The appliance's own firewall has no output rules; allow the HTTPS egress to the collector in the firewall in front of the machine.
