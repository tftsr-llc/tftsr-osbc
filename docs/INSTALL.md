# Installing an SBC from the ISO

The ISO boots a machine or a VM and asks a few questions on the console. It then erases one disk, puts the system on it and writes the settings of the node. It needs no network, and it installs the same system that is in the qcow2 image ([packaging/appliance](../packaging/appliance/README.md)).

## Before you start

- An x86-64 machine with at least 20 GB of disk and 4 GB of memory ([SYSTEM-REQUIREMENTS.md](SYSTEM-REQUIREMENTS.md) has the sizes for a production load), with BIOS or UEFI. **Secure Boot must be off:** the kernel module of the media relay is not signed.
- Two network ports: one for management, one for SIP and audio. A pair needs a third for the link between the nodes. Bonds and VLANs are possible.
- For each link: its address with the prefix length, and the gateway. Also the networks that may reach management, and the name servers.
- An SSH public key, if you want SSH. SSH takes keys only.

Check the ISO against its published SHA-256 **from a source you trust** before you use it: `sha256sum -c osbc-X.Y.Z.iso.sha256`. The installer checks the medium for damage and the packages against their signature. It cannot tell you that the ISO itself is genuine, because a changed ISO would bring a changed installer.

## The installation

1. Write the ISO to a DVD or a USB stick (`dd if=osbc-X.Y.Z.iso of=/dev/sdX bs=4M`), or attach it to the VM or the machine's remote console, and start from it.
2. The installer is offered on the screen and on the first serial line (115200 baud). Press Enter on the one you want to use; the other one is then locked out.
3. Answer the questions. Disks are listed with their serial number and what they hold; one that is in use, or that is a path to a multipath disk, cannot be chosen, and a member of a RAID array is marked. The medium itself is not in the list. An answer counts once its question is there: what was typed or pasted before does not count, and an Enter alone in the first second behind a question asks it again: press Enter once more to leave it empty. Network ports are listed with their address and whether they have a link.
4. Read the summary. `change` starts the questions again and `cancel` changes nothing. To go on, type `install` and then the name of the disk. **Everything on that disk is erased.**
5. The installer checks the medium first, and that the disk is still the one you chose, before it touches the disk. When it says that the system is installed, remove the medium and press Enter.

If a step fails, the installer says which one and removes the partition table, so that half a system does not start. When it cannot do that, for example because the disk is gone, it says so: erase the disk yourself. The installation can be started again from the questions. If you give up on a disk after a failure, erase it before it leaves your hands: keys that were already written are not overwritten.

## After the restart

- The web interface is at `https://ADDRESS:8443`, for the administrator you named. Its certificate is signed by itself: replace it ([OPERATIONS.md](OPERATIONS.md)).
- The console user is `osbcadmin`, with the same password as the first administrator. The login gives the commands of the SBC and nothing else: there is no shell, no `sudo` and no root ([CONSOLE.md](CONSOLE.md); type `help`). SSH is for the same user, with the key you gave. The two passwords are separate from then on: changing one does not change the other.
- Give every person their own SSH key, on the page Users and tokens: with it they open the console under their own name and role.
- A system that is damaged beyond what the console can repair is installed again from the ISO, and its configuration comes back with `backup restore`: make a backup (`backup create`, on a USB medium) after each larger change, and keep its passphrase elsewhere.
- The firewall rules of the configuration are in force from the first start, and a port that you did not configure stays unused.
- The first configuration (the links, no trunks and no routes) is applied by `osbc-firstboot.service`, before the web interface starts. When it could not be applied, `show logs first-boot` in the console says why, and the next start tries again.
- Install the license, then the trunks and routes. A pair is formed in the web interface once both nodes are installed and licensed.
- The signed packages of the release are kept in `/var/lib/osbc-upgrade/previous`: they are the way back of the first upgrade. The public key of the releases is in `/etc/osbc/upgrade-keys`. The ISO of a later release is also its upgrade medium ([UPGRADE.md](UPGRADE.md)).

## How it is built

`make iso OSBC_VERSION=X.Y.Z OSBC_RELEASE_DATE=YYYY-MM-DD OSBC_MIN_FROM=X.Y.Z RELEASE_PUB=FILE` with `SIGN_VAULT_KEY=MOUNT/KEY` (the release key, [UPGRADE.md](UPGRADE.md)) or `SIGN_KEY=FILE` (a test key) writes `packaging/iso/out/osbc-X.Y.Z.iso` and its SHA-256. With a key in a file the name ends in `-test.iso`, and the medium may carry the keys of development; every other build with a version is refused while it would ([SUPPORT-BUNDLE.md](SUPPORT-BUNDLE.md)). The manifest and the first screen of the installer say that it is a test medium, and an SBC that runs a release does not take it as an upgrade. To make a test image or package without a medium, give `OSBC_TEST_RELEASE=1`. A node installed from it trusts that key for its upgrades. A build with the release key is also refused while the enterprise number of the SNMP modules is the one reserved for documentation (`internal/pen`); a test ISO is not. The first screen of the installer shows the id of the key. The build runs the checks of the appliance (`check-appliance.sh`) on the system that goes on the ISO.

| On the ISO | What it is |
|---|---|
| `images/root.sqfs` | the file system of the appliance image, unchanged: this is what is copied to the disk |
| `images/installer.sqfs` | the few files of the live system: the installer, its units and the public key |
| `images/SHA256SUMS` | finds a damaged medium |
| `repo/`, `manifest.json`, `manifest.json.sig` | the signed packages: the upgrade medium |
| `mibs/` | the SNMP MIB modules, for your monitoring system ([ALARMS.md](ALARMS.md)) |
| `boot/` | GRUB for BIOS and UEFI, the kernel, and an initramfs with our module (`packaging/iso/dracut`) that finds the medium the machine was started from, by its label `OSBC_INSTALL` and the sum of its images |

The live system lays `installer.sqfs` over `root.sqfs` and keeps every change in memory. It starts the installer and no service of the SBC, and it has no login and no shell on any terminal, also when it cannot start; its boot menu cannot be edited. The build fails when a package in `repo/` is not the very one installed in the image.

The installed disk is GPT with a BIOS boot partition, an EFI partition and an xfs root. It starts on either firmware, and it finds its root file system by its UUID, so an older OSBC disk in the same machine is not started by mistake.
