#!/usr/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# The dracut module of the installer ISO: it finds the medium by its label and makes the root file system of the live system of the images on it.
# Installed as /usr/lib/dracut/modules.d/95osbc-iso in the stage that makes the initramfs of the ISO, and nowhere else.

check() { return 255; } # only when it is asked for by name

depends() { echo base; }

installkernel() { instmods squashfs overlay loop isofs cdrom sr_mod sd_mod uas usb_storage ahci ata_piix; }

install() {
    inst_multiple mount umount losetup mkdir blkid sha256sum cut sleep
    inst_hook cmdline 90 "$moddir/osbc-iso-cmdline.sh"
    inst_hook mount 99 "$moddir/osbc-iso-mount.sh"
}
