#!/usr/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# There is no root= on the kernel's command line of the ISO: this says that the root comes from the mount hook, and waits for the medium.
# shellcheck disable=SC2034 # dracut reads the two
root=osbc-iso
# shellcheck disable=SC2034
rootok=1
wait_for_dev -n /dev/disk/by-label/OSBC_INSTALL
