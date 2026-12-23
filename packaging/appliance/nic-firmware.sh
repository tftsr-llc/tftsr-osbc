#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Copies the firmware files of server network cards out of the package linux-firmware (packaging/appliance/Containerfile).
#   nic-firmware.sh SOURCE TARGET LICENSES
# A name of the list that matches nothing stops the build: a renamed folder must not leave a network card without its firmware unseen.
set -eu
src=$1 dst=$2 lic=$3

# bnx2, bnx2x, tigon: Broadcom; qed: Marvell FastLinQ; cxgb4: Chelsio; intel/ice: Intel E810 (without it the card has one queue); mellanox: switch and ConnectX
names='bnx2 bnx2x tigon qed cxgb4 intel/ice mellanox'

mkdir -p "$dst" "$lic"
for n in $names; do
	[ -d "$src/$n" ] && [ -n "$(ls -A "$src/$n")" ] || { echo "nic-firmware.sh: $src/$n is not in the package" >&2; exit 1; }
	mkdir -p "$dst/$(dirname "$n")"
	cp -a "$src/$n" "$dst/$n"
done
# older names of bnx2x that are files, or links to files, next to its folder
for f in "$src"/bnx2x-*; do
	[ ! -e "$f" ] || cp -a "$f" "$dst/"
done
# every link leads to a file that was copied
bad=$(find "$dst" -type l ! -exec test -e {} \; -print)
[ -z "$bad" ] || { echo "nic-firmware.sh: links that lead nowhere: $bad" >&2; exit 1; }
found=0
for d in /usr/share/licenses/linux-firmware /usr/share/licenses/linux-firmware-whence /usr/share/doc/linux-firmware /usr/share/doc/linux-firmware-whence; do
	[ ! -d "$d" ] || { cp -a "$d/." "$lic/"; found=1; }
done
[ "$found" = 1 ] || { echo "nic-firmware.sh: the package has no license texts" >&2; exit 1; }
ls "$lic" | grep -q WHENCE || { echo "nic-firmware.sh: WHENCE, which says the license of each file, is missing" >&2; exit 1; }
du -sh "$dst" "$lic"
