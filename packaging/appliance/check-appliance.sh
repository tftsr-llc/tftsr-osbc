#!/bin/sh
# Checks the root file system of the appliance (packaging/appliance) against what it must carry, while the disk is being written
# and after it is written:
#
#   check-appliance.sh ROOT [DISK]
#
# ROOT is the root of the appliance file system: a directory, or the mounted file system. DISK, when given, is the whole-disk device
# the file system was written to (a loop device): its partition table, its boot code and the SELinux labels under ROOT are checked too.
#
# Exits 0 when every check passes, 1 when one fails (each check prints its result), 2 on a usage error. Run on the product image alone
# it fails: the image has no kernel, no bootloader and no cloud-init, so a build that leaves one of them out stops here.
set -u
# Scripts are run from anywhere: CDPATH must not make cd print or change the directory.
unset CDPATH

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "usage: $0 ROOT [DISK]" >&2
    exit 2
fi
root=$1
disk=${2:-}
if [ ! -d "$root" ]; then
    echo "not a directory: $root" >&2
    exit 2
fi

# The checks need root (chroot, mount for the sshd query), and run in a private mount namespace of their own: the bind mounts they make
# must not reach the host's mount table. The namespace is verified (PID 1's differs), not taken on trust from the environment.
if [ "$(id -u)" -ne 0 ]; then
    echo "check-appliance.sh: run as root" >&2
    exit 2
fi
if [ "$(readlink /proc/self/ns/mnt 2>/dev/null)" = "$(readlink /proc/1/ns/mnt 2>/dev/null)" ]; then
    [ -z "${OSBC_APPLIANCE_NS:-}" ] || { echo "check-appliance.sh: still in the host's mount namespace after unshare" >&2; exit 2; }
    command -v unshare >/dev/null 2>&1 || { echo "check-appliance.sh: unshare is not installed" >&2; exit 2; }
    OSBC_APPLIANCE_NS=1 exec unshare --mount --propagation private -- sh "$0" "$@"
fi

checks=0
failed=0

# check DESCRIPTION COMMAND [ARGUMENT...]: runs the command and prints its result.
check() {
    desc=$1
    shift
    checks=$((checks + 1))
    if "$@" >/dev/null 2>&1; then
        echo "ok    $desc"
    else
        echo "FAIL  $desc"
        failed=$((failed + 1))
    fi
}

# The kernel: exactly one directory under /usr/lib/modules (a second kernel would make the boot entry ambiguous).
kver=
kcount=0
for d in "$root"/usr/lib/modules/*; do
    if [ -d "$d" ]; then
        kver=$(basename "$d")
        kcount=$((kcount + 1))
    fi
done
if [ "$kcount" -ne 1 ]; then
    kver=
fi

kernel_installed() { [ -n "$kver" ] && [ -f "$root/usr/lib/modules/$kver/vmlinuz" ]; }
kernel_in_boot() { [ -n "$kver" ] && [ -f "$root/boot/vmlinuz-$kver" ]; }
initramfs_present() { [ -n "$kver" ] && [ -f "$root/boot/initramfs-$kver.img" ]; }

# The names in the initramfs (a compressed cpio archive, read with the host's tools so that a read-only mount can be checked).
initramfs_names() {
    img="$root/boot/initramfs-$kver.img"
    magic=$(od -An -tx1 -N4 "$img" 2>/dev/null | tr -d ' ')
    case "$magic" in
        1f8b*) gzip -dc "$img" ;;
        28b52ffd) zstd -dc "$img" ;;
        fd377a58*) xz -dc "$img" ;;
        *) return 1 ;;
    esac | cpio -t 2>/dev/null
}

# The initramfs must carry the drivers of the virtual hardware and the root file system, whatever the build host has. A driver that
# the kernel has built in (modules.builtin) needs no file in the initramfs.
initramfs_drivers() {
    [ -n "$kver" ] || return 1
    listing=$(initramfs_names) || return 1
    builtin="$root/usr/lib/modules/$kver/modules.builtin"
    for m in virtio_scsi virtio_net virtio_pci xfs; do
        printf '%s\n' "$listing" | grep -q "/$m\.ko" && continue
        grep -q "/$m\.ko$" "$builtin" 2>/dev/null && continue
        return 1
    done
}

# GRUB for SeaBIOS (i386-pc): the boot code, and the xfs module it loads the kernel with.
grub_files() { [ -f "$root/usr/lib/grub/i386-pc/boot.img" ] && [ -f "$root/usr/lib/grub/i386-pc/xfs.mod" ]; }
grub_cfg_has() { grep -q -- "$1" "$root/boot/grub2/grub.cfg" 2>/dev/null; }
grub_finds_root() { grub_cfg_has 'search --no-floppy --label osbc-root --set=root'; }
grub_boots_kernel() { [ -n "$kver" ] && grub_cfg_has "linux /boot/vmlinuz-$kver root=LABEL=osbc-root" && grub_cfg_has "initrd /boot/initramfs-$kver.img"; }
grub_serial_console() { grub_cfg_has 'console=ttyS0,115200n8'; }
fstab_root() { grep -Eq '^LABEL=osbc-root[[:space:]]+/[[:space:]]+xfs[[:space:]]' "$root/etc/fstab" 2>/dev/null; }

# SELinux: enforcing, the targeted policy and its file contexts are in the image.
selinux_enforcing() {
    grep -qx 'SELINUX=enforcing' "$root/etc/selinux/config" 2>/dev/null &&
        grep -qx 'SELINUXTYPE=targeted' "$root/etc/selinux/config" 2>/dev/null &&
        [ -f "$root/etc/selinux/targeted/contexts/files/file_contexts" ]
}

# The product: its binaries, its units, drop-ins and settings, byte for byte as the repository has them.
product_binaries() {
    for b in osbc-render osbc-audit osbc-api osbc-apply osbc-license osbc-cli osbc-sigstatus osbc-reaper osbc-keepcalls osbc-crl osbc-ha osbc-maint osbc-upgrade osbc-upgrade-web osbc-files osbc-logfwd osbc-lost osbc-lost-setup osbc-i3log osbc-i3log-setup osbc-msrp osbc-msrp-setup osbc-siprec osbc-siprec-setup osbc-dialog osbc-cdr osbc-trace osbc-support osbc-snmp osbc-snmp-setup; do
        [ -x "$root/usr/sbin/$b" ] || return 1
    done
    [ -x "$root/usr/sbin/kamailio" ] || [ -x "$root/usr/bin/kamailio" ] || return 1
    [ -e "$root/usr/bin/rtpengine" ] || [ -e "$root/usr/sbin/rtpengine" ]
}
product_units_match() {
    for f in "$repo"/packaging/sbc/osbc-*.service "$repo"/packaging/sbc/osbc-*.path "$repo"/packaging/sbc/osbc-*.timer; do
        cmp -s "$f" "$root/usr/lib/systemd/system/$(basename "$f")" || return 1
    done
}
product_dropins_match() {
    cmp -s "$repo/packaging/sbc/osbc-hardening.conf" "$root/usr/lib/systemd/system/kamailio.service.d/osbc-hardening.conf" &&
        cmp -s "$repo/packaging/sbc/osbc-hardening-instance.conf" "$root/usr/lib/systemd/system/kamailio@.service.d/osbc-hardening.conf" &&
        cmp -s "$repo/packaging/sbc/valkey-osbc.conf" "$root/usr/lib/systemd/system/valkey.service.d/10-osbc.conf" &&
        cmp -s "$repo/packaging/sbc/chronyd-not-in-a-container.conf" "$root/etc/systemd/system/chronyd.service.d/10-osbc.conf"
}
product_settings_match() {
    cmp -s "$repo/packaging/sbc/sysctl-osbc.conf" "$root/usr/lib/sysctl.d/50-osbc.conf" &&
        cmp -s "$repo/packaging/sbc/modules-osbc.conf" "$root/usr/lib/modules-load.d/50-osbc.conf" &&
        cmp -s "$repo/packaging/sbc/osbc-tmpfiles.conf" "$root/usr/lib/tmpfiles.d/osbc.conf" &&
        cmp -s "$repo/packaging/sbc/kamailio-tmpfiles.conf" "$root/etc/tmpfiles.d/kamailio.conf" &&
        cmp -s "$repo/packaging/sbc/valkey-tmpfiles.conf" "$root/etc/tmpfiles.d/valkey.conf" &&
        cmp -s "$repo/packaging/sbc/chrony.conf" "$root/etc/chrony.conf"
}

# The MIB modules of the package are there, and a release does not have them under the enterprise number that is reserved for documentation (RFC 5612). A build without
# a version (0.0.0) is no release; a test medium with a version is checked with OSBC_DOCUMENTATION_NUMBER=allowed.
product_mibs() {
    list=$(sed -n 's/^0644 docs\/[^ ]* \(\/usr\/share\/osbc\/mibs\/.*\)$/\1/p' "$repo/packaging/osbc/files.list")
    [ -n "$list" ] || return 1
    for m in $list; do [ -s "$root$m" ] || return 1; done
}
product_enterprise_number() {
    [ "${OSBC_DOCUMENTATION_NUMBER:-}" != allowed ] || return 0
    [ "$(chroot "$root" rpm -q --qf '%{VERSION}' osbc)" != 0.0.0 ] || return 0
    ! grep -Eq 'enterprises[[:space:]]+32473([^0-9]|$)' "$root"/usr/share/osbc/mibs/*.txt
}

# Enabled at boot: a symbolic link to the unit under /etc/systemd/system (systemctl enable makes one).
enabled_at_boot() { find "$root/etc/systemd/system" -name "$1" -type l 2>/dev/null | grep -q .; }
product_enabled() {
    for u in osbc-license-publish.service osbc-license-publish.path osbc-license-publish.timer osbc-license-clock-ack.path \
        osbc-sigstatus.timer osbc-firewall.service osbc-hostnet-boot.service osbc-reaper.timer osbc-keepcalls.service osbc-crl-fetch.timer \
        osbc-crl-fetch.path osbc-crl-install.timer osbc-crl-install.path osbc-upgrade-recover.service osbc-upgrade-web.path osbc-files.path osbc-files-net.path osbc-cdr.service osbc-trace.service osbc-snmp.service osbc-support.path osbc-support-clean.timer osbc-lost.service osbc-lost.socket osbc-msrp.service osbc-msrp.socket osbc-siprec.service osbc-dialog.service osbc-i3log.service osbc-i3log.socket osbc-maint.path osbc-logfwd.service chronyd.service; do
        enabled_at_boot "$u" || return 1
    done
}
# The management plane starts only once the operator has set it up (the unit says so), so it is not enabled in the image.
api_not_enabled() { ! enabled_at_boot osbc-api.service; }

# No host identity and no secrets: the disk is the same for every machine that boots it.
no_random_seed() { [ ! -e "$root/var/lib/systemd/random-seed" ]; }
no_auto_connection() { grep -qx 'no-auto-default=\*' "$root/usr/lib/NetworkManager/conf.d/50-osbc-appliance.conf" 2>/dev/null; }
machine_id_empty() { [ -f "$root/etc/machine-id" ] && [ ! -s "$root/etc/machine-id" ]; }
no_ssh_host_keys() { set -- "$root"/etc/ssh/ssh_host_*; [ ! -e "$1" ]; }
no_authorized_keys() {
    ! find "$root/etc" "$root/root" "$root/home" "$root/usr" "$root/opt" "$root/srv" -name authorized_keys 2>/dev/null | grep -q .
}
# Private key material anywhere the image holds files (a key in /usr or /opt is as much a secret as one in /etc).
no_private_keys() {
    r=0
    grep -rIqsE '^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----' "$root/etc" "$root/root" "$root/home" "$root/var" "$root/usr" "$root/opt" "$root/srv" || r=$?
    [ "$r" -eq 1 ]
}
root_locked() { [ -f "$root/etc/shadow" ] && grep -Eq '^root:[!*]' "$root/etc/shadow"; }
# Every password field of shadow is locked (! or *): a hash of any scheme and an empty field (a login with no password) are refused.
# In gshadow an empty field is a group with no password (members only); any other value that is not locked is refused.
no_password_hashes() {
    [ -f "$root/etc/shadow" ] && [ -f "$root/etc/gshadow" ] || return 1
    awk -F: '$2 !~ /^[!*]/ { bad = 1 } END { exit bad }' "$root/etc/shadow" &&
        awk -F: '$2 != "" && $2 !~ /^[!*]/ { bad = 1 } END { exit bad }' "$root/etc/gshadow"
}
# The appliance manifest: the package list and the kernel the image was built with (build.sh copies both next to the disk).
manifest_written() {
    [ -n "$kver" ] && [ -s "$root/etc/osbc-appliance-packages.txt" ] &&
        [ "$(cat "$root/etc/osbc-appliance-kernel" 2>/dev/null)" = "$kver" ]
}
# The kernel and the bootloader are not upgraded by dnf: the boot entry (written by the appliance build) would go out of step.
dnf_excludes_boot() {
    grep -Eq '^exclude=.*kernel\*' "$root/etc/dnf/dnf.conf" 2>/dev/null &&
        grep -Eq '^exclude=.*grub2\*' "$root/etc/dnf/dnf.conf" 2>/dev/null
}
# Container markers of the build that exported the tree (docker writes /.dockerenv, podman /run/.containerenv): none may reach the disk.
no_container_markers() { [ ! -e "$root/.dockerenv" ] && [ ! -L "$root/.dockerenv" ] && [ ! -e "$root/run/.containerenv" ] && [ ! -L "$root/run/.containerenv" ]; }
hostname_empty() { [ ! -s "$root/etc/hostname" ]; }
hosts_default() { [ -f "$root/etc/hosts" ] && ! grep -Eqv '^(#|[[:space:]]*$|.*localhost)' "$root/etc/hosts"; }
resolv_empty() { [ ! -f "$root/etc/resolv.conf" ] || ! grep -q '^nameserver' "$root/etc/resolv.conf"; }
dbus_id_is_link() { [ ! -e "$root/var/lib/dbus/machine-id" ] || [ -L "$root/var/lib/dbus/machine-id" ]; }
no_cloud_state() {
    [ ! -e "$root/var/lib/cloud/instance" ] && [ -z "$(ls -A "$root/var/lib/cloud/instances" 2>/dev/null)" ]
}

# cloud-init: the Proxmox cloud-init drive is read through NoCloud, sshd takes keys only, and the units run at boot.
cloud_init_installed() { [ -x "$root/usr/bin/cloud-init" ]; }
cloud_init_nocloud() { grep -Eq '^datasource_list: \[ *NoCloud' "$root/etc/cloud/cloud.cfg.d/90-osbc-appliance.cfg" 2>/dev/null; }
# cloud-init's ntp module writes /etc/chrony.conf (and installs chrony) unless it is switched off: the product's chrony.conf, with the
# two sources the license needs, must stay.
cloud_init_no_ntp() {
    grep -A1 '^ntp:' "$root/etc/cloud/cloud.cfg.d/90-osbc-appliance.cfg" 2>/dev/null | grep -qx '  enabled: false'
}
cloud_init_units() {
    for u in cloud-init-local.service cloud-init.service cloud-config.service cloud-final.service; do
        enabled_at_boot "$u" || return 1
    done
}
# sshd -T refuses to run without host keys, and the image has none (the first boot makes them). For the one query a temporary key is
# bound over the image's /var/tmp, and the host's /dev over its /dev (the image has no /dev/null node yet: the build binds /dev only
# later). Both are unmounted again: the image is not written, and a read-only mount can be checked.
sshd_effective() {
    kd=$(mktemp -d) || return 1
    if ! ssh-keygen -q -t ed25519 -N '' -f "$kd/hostkey"; then
        rm -rf "$kd"
        return 1
    fi
    if ! mount --bind /dev "$root/dev"; then
        rm -rf "$kd"
        return 1
    fi
    if ! mount --bind "$kd" "$root/var/tmp"; then
        umount "$root/dev" 2>/dev/null
        rm -rf "$kd"
        return 1
    fi
    out=$(chroot "$root" /usr/sbin/sshd -T -o HostKey=/var/tmp/hostkey 2>/dev/null)
    rc=$?
    umount "$root/var/tmp" || rc=1
    umount "$root/dev" || rc=1
    rm -rf "$kd"
    [ "$rc" -eq 0 ] || return 1
    printf '%s\n' "$out"
}

# The effective configuration, as sshd reads it (sshd -T): the drop-in is 00-, so it is read before the distribution's files.
sshd_keys_only() {
    [ -f "$root/etc/ssh/sshd_config.d/00-osbc-appliance.conf" ] || return 1
    eff=$(sshd_effective) || return 1
    printf '%s\n' "$eff" | grep -qx 'passwordauthentication no' &&
        printf '%s\n' "$eff" | grep -qx 'kbdinteractiveauthentication no' &&
        printf '%s\n' "$eff" | grep -qx 'permitrootlogin no' &&
        printf '%s\n' "$eff" | grep -qx 'permitemptypasswords no' &&
        printf '%s\n' "$eff" | grep -qx 'pubkeyauthentication yes'
}
sshd_enabled() { enabled_at_boot sshd.service; }
# The journal: sealed and on disk by the image's drop-in; the drop-in of the retention is a link to the file of the helper; no group (adm, wheel) reads it through
# an ACL (the tmpfiles.d file of the image has none of the vendor's, and a tree that was booted has none on the directories); the unit that removes the ACLs at
# every boot is enabled.
journal_sealed_on_disk() {
    c="$root/usr/lib/systemd/journald.conf.d/99-osbc-enforce.conf"
    grep -qx 'Seal=yes' "$c" && grep -qx 'Storage=persistent' "$c" &&
        grep -qx 'ExecStartPost=-/usr/sbin/osbc-journal-check' "$root/usr/lib/systemd/system/systemd-journald.service.d/50-osbc-check.conf" &&
        [ -x "$root/usr/sbin/osbc-journal-check" ]
}
# The helper that installs the configuration writes a number in /etc/osbc-journal; the drop-in of journald is made by the unit, so it is no link, and there is no
# drop-in in the image until a retention is configured.
journal_retention_unit() {
    [ -f "$root/usr/lib/systemd/system/osbc-journal-retention.service" ] && [ -x "$root/usr/sbin/osbc-journal-retention" ] &&
        [ -d "$root/etc/osbc-journal" ] && [ ! -L "$root/etc/systemd/journald.conf.d/61-osbc-retention.conf" ] &&
        [ ! -e "$root/etc/osbc-journal/retention_days" ]
}
journal_has_no_group_acls() {
    ! grep -Eq '^a\+?[[:space:]]+/(var|run)/log/journal' "$root/etc/tmpfiles.d/systemd.conf" || return 1
    [ -f "$root/etc/tmpfiles.d/systemd.conf" ] || return 1
    command -v getfacl >/dev/null 2>&1 || return 0
    for d in "$root/var/log/journal" "$root/run/log/journal"; do
        [ -d "$d" ] || continue
        ! getfacl -R -p "$d" 2>/dev/null | grep -Eq '^(default:)?group:(adm|wheel):' || return 1
    done
}
journal_acl_unit_enabled() { enabled_at_boot osbc-journal-acl.service; }
serial_getty_unit() { [ -f "$root/usr/lib/systemd/system/serial-getty@.service" ]; }

# The disk, when it is given: the GPT layout (BIOS boot partition, then the root file system), no EFI partition, the boot code of GRUB
# in the MBR, and the SELinux labels of every file under ROOT as the policy of the image gives them.
partition() {
    case "$disk" in
        *[0-9]) echo "${disk}p$1" ;;
        *) echo "${disk}$1" ;;
    esac
}
disk_layout() {
    layout=$(sfdisk -d "$disk" 2>/dev/null) || return 1
    printf '%s\n' "$layout" | grep -q '^label: gpt' || return 1
    printf '%s\n' "$layout" | grep -q 'type=21686148-6449-6E6F-744E-656564454649' || return 1
    printf '%s\n' "$layout" | grep -q 'type=4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709' || return 1
    ! printf '%s\n' "$layout" | grep -q 'C12A7328-F81F-11D2-BA4B-00A0C93EC93B'
}
root_partition_label() { [ "$(blkid -s LABEL -o value "$(partition 2)" 2>/dev/null)" = osbc-root ]; }
root_partition_xfs() { [ "$(blkid -s TYPE -o value "$(partition 2)" 2>/dev/null)" = xfs ]; }
# GRUB's boot.img is the MBR's first 92 bytes, then its sector pointers (92 to 103, set when the core image is installed), and the
# partition table is at 446 (the protective entry of the GPT). The signature 55 aa ends the sector.
mbr_boot_code() {
    cmp -s -n 92 "$disk" "$root/usr/lib/grub/i386-pc/boot.img" &&
        [ "$(od -An -tx1 -j510 -N2 "$disk" | tr -d ' ')" = 55aa ]
}
# The labels setfiles would still change, and the contexts the loaded policy does not know (those are reported as invalid).
selinux_labels() {
    fc="$root/etc/selinux/targeted/contexts/files/file_contexts"
    [ -f "$fc" ] || return 1
    out=$(setfiles -n -v -r "$root" "$fc" "$root" 2>&1) || return 1
    ! printf '%s\n' "$out" | grep -Eq '^Would relabel|is invalid'
}

echo "appliance root: $root"
check "a kernel is installed under /usr/lib/modules" kernel_installed
check "the kernel is in /boot" kernel_in_boot
check "an initramfs for the kernel is in /boot" initramfs_present
check "the initramfs has the virtio-scsi, virtio-net, virtio-pci and xfs drivers" initramfs_drivers
check "GRUB boot code for SeaBIOS is installed" grub_files
check "grub.cfg finds the root file system by its label" grub_finds_root
check "grub.cfg boots the installed kernel and its initramfs" grub_boots_kernel
check "grub.cfg sends the console to the serial port" grub_serial_console
check "fstab mounts the root file system by label, as xfs" fstab_root
check "SELinux is enforcing (targeted policy, file contexts present)" selinux_enforcing
check "the product's binaries are installed" product_binaries
check "the product's units are the repository's (packaging/sbc)" product_units_match
check "the product's unit drop-ins are the repository's" product_dropins_match
check "the product's sysctl.d, modules-load.d and tmpfiles.d settings are the repository's" product_settings_match
check "the product's units that run at boot are enabled" product_enabled
check "the MIB modules are installed" product_mibs
check "a release has its own enterprise number" product_enterprise_number
check "osbc-api is left for the operator to enable" api_not_enabled
check "cloud-init's units run at boot" cloud_init_units
check "cloud-init is installed" cloud_init_installed
check "cloud-init reads the Proxmox cloud-init drive (NoCloud)" cloud_init_nocloud
check "cloud-init's ntp module is off (the product's chrony.conf stays)" cloud_init_no_ntp
check "the journal is sealed and kept on disk (99-osbc-enforce.conf), and checked after every start of journald" journal_sealed_on_disk
check "the retention unit is installed, the drop-in of journald is no link and no retention is set in the image" journal_retention_unit
check "no ACL gives adm or wheel read access to the journal" journal_has_no_group_acls
check "the unit that removes the ACLs of the journal is enabled" journal_acl_unit_enabled
check "sshd runs at boot" sshd_enabled
check "sshd takes keys only and no root login" sshd_keys_only
check "a serial getty unit is installed" serial_getty_unit
check "machine-id is present and empty" machine_id_empty
check "no random seed of the build is in the image" no_random_seed
check "a port without a setting of its own gets no address by itself" no_auto_connection
check "no SSH host keys" no_ssh_host_keys
check "no authorized_keys file in etc, root, home, usr, opt, srv" no_authorized_keys
check "no private key material in etc, root, home, var, usr, opt, srv" no_private_keys
check "root is locked" root_locked
check "every password field in shadow and gshadow is locked (no hash, no empty field)" no_password_hashes
check "dnf excludes kernel* and grub2* from upgrades" dnf_excludes_boot
check "the appliance manifest (packages and kernel) is in the image" manifest_written
check "no container markers (/.dockerenv, /run/.containerenv)" no_container_markers
check "no host name in /etc/hostname" hostname_empty
check "/etc/hosts has only the defaults" hosts_default
check "/etc/resolv.conf has no nameserver of the build" resolv_empty
check "/var/lib/dbus/machine-id is absent or a link" dbus_id_is_link
check "no cloud-init state from a previous boot" no_cloud_state

if [ -n "$disk" ]; then
    echo "disk: $disk"
    check "the disk is GPT: BIOS boot partition, Linux root partition, no EFI partition" disk_layout
    check "the root partition is labelled osbc-root" root_partition_label
    check "the root partition is xfs" root_partition_xfs
    check "the MBR carries GRUB's boot code" mbr_boot_code
    check "every file under the root carries the SELinux label the policy gives it" selinux_labels
fi

echo "checks: $checks, failed: $failed"
[ "$failed" -eq 0 ]
