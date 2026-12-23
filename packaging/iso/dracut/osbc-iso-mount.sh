#!/usr/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# The live system: the appliance's file system (root.sqfs, read-only) under the installer's few files (installer.sqfs), with everything that is written in
# memory. /run goes along to the live system, so the medium and the image are still mounted there: the installer copies the image to the disk.
# The medium is the one the machine was started from, not another with the same label: GRUB, which was read from it, names the sum of its images.
osbc_iso_medium() {
    want=$(getarg osbc.medium=) && [ -n "$want" ] || return 1
    tries=0
    while [ "$tries" -lt 30 ]; do
        for dev in $(blkid -c /dev/null -o device -t LABEL=OSBC_INSTALL); do
            mount -t iso9660 -o ro "$dev" /run/osbc/medium 2>/dev/null || continue
            [ "$(sha256sum /run/osbc/medium/images/SHA256SUMS | cut -c1-32)" = "$want" ] && return 0
            umount /run/osbc/medium
        done
        tries=$((tries + 1))
        sleep 1
    done
    return 1
}
osbc_iso_mount() {
    mkdir -p /run/osbc/medium /run/osbc/image /run/osbc/installer /run/osbc/rw || return 1
    osbc_iso_medium || return 1
    mount -t squashfs -o ro,loop /run/osbc/medium/images/root.sqfs /run/osbc/image || return 1
    mount -t squashfs -o ro,loop /run/osbc/medium/images/installer.sqfs /run/osbc/installer || return 1
    mount -t tmpfs -o mode=0755,size=50% osbc-live /run/osbc/rw || return 1
    mkdir -p /run/osbc/rw/upper /run/osbc/rw/work || return 1
    mount -t overlay -o lowerdir=/run/osbc/installer:/run/osbc/image,upperdir=/run/osbc/rw/upper,workdir=/run/osbc/rw/work osbc-live "$NEWROOT"
}
[ -e "$NEWROOT/usr" ] || osbc_iso_mount || die "the OSBC medium cannot be used"
