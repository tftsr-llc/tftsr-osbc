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
# it fails: the image has no kernel, no bootloader and no sshd, so a build that leaves one of them out stops here.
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
    for b in osbc-render osbc-audit osbc-api osbc-apply osbc-license osbc-dns osbc-cli osbc-sigstatus osbc-reaper osbc-keepcalls osbc-mediafw osbc-crl osbc-ha osbc-maint osbc-upgrade osbc-upgrade-web osbc-files osbc-logfwd osbc-lost osbc-lost-setup osbc-i3log osbc-i3log-setup osbc-msrp osbc-msrp-setup osbc-siprec osbc-siprec-setup osbc-dialog osbc-cdr osbc-trace osbc-support osbc-console osbc-snmp osbc-snmp-setup; do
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
        osbc-sigstatus.timer osbc-firewall.service osbc-hostnet-boot.service osbc-reaper.timer osbc-mediafw.timer osbc-keepcalls.service osbc-crl-fetch.timer \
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
# The file that sshd reads is there from the start, with no key in it.
no_authorized_keys() {
    [ ! -e "$root/etc/osbc-console/osbcadmin.keys" ] || return 1
    ! find "$root/etc" "$root/root" "$root/home" "$root/usr" "$root/opt" "$root/srv" -name 'authorized_keys*' -exec grep -lv '^#' {} + 2>/dev/null | grep -q .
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

# The first start of a virtual machine: the reader of the hypervisor's drive (address, host name, SSH key) and the growth of the root file system. Nothing that runs what
# such a drive names is there.
first_start_units() { enabled_at_boot osbc-seed.service && enabled_at_boot osbc-grow-root.service && [ -x "$root/usr/sbin/osbc-grow-root" ] && [ -x "$root/usr/bin/growpart" ]; }
no_cloud_init() { [ ! -e "$root/usr/bin/cloud-init" ] && [ ! -e "$root/etc/cloud/cloud.cfg" ]; }

# ---- the closed system (docs/CONSOLE.md) ----
# A test image has root access and says so. It passes only when the caller says that it is one (OSBC_TEST_ACCESS=1): a release never does.
test_image=${OSBC_TEST_ACCESS:-0}
marker="$root/etc/osbc/TEST-IMAGE"
right_kind_of_image() {
    case "$test_image" in
        0) [ ! -e "$marker" ] && [ ! -L "$marker" ] && [ ! -e "$root/etc/ssh/sshd_config.d/00-a-osbc-test-image.conf" ] ;;
        1) [ -f "$marker" ] && grep -q 'TEST IMAGE' "$root/etc/issue" ;;
        *) return 1 ;;
    esac
}
# What somebody sees who has not logged in: the product, not the operating system and its kernel. The version is on the screen and a serial line only, not on the network.
names_the_product_alone() {
    v=$(chroot "$root" rpm -q --qf '%{VERSION}' osbc) || return 1
    grep -qx 'OSBC Session Border Controller' "$root/etc/issue" && grep -Eq "^Version +$v( \(.*\))?\$" "$root/etc/issue.d/osbc.issue" || return 1
    [ "$(cat "$root/usr/share/osbc/ssh-banner")" = 'OSBC Session Border Controller' ] && ! grep -qF "$v" "$root/etc/issue.net" || return 1
    # (a letter behind a backslash is a value of the system: only the host name is one that may be shown)
    ! cat "$root/etc/issue" "$root/etc/issue.net" "$root"/etc/issue.d/* "$root/usr/share/osbc/ssh-banner" | sed 's/\\n//g' | grep -Eiq 'rocky|linux|kernel|\\'
}
# The shell of every account: the console for osbcadmin, none for the others (in a test image root has one).
only_the_console() {
    grep -Eq '^osbcadmin:[^:]*:[0-9]+:[0-9]+:[^:]*:/usr/share/osbc/console-home:/usr/sbin/osbc-console$' "$root/etc/passwd" || return 1
    awk -F: -v t="$test_image" '
        $1 == "osbcadmin" { next }
        $1 == "root" && t == 1 { next }
        $7 !~ /\/(nologin|false)$/ { bad = 1 }
        $3 == 0 && $1 != "root" { bad = 1 }
        END { exit bad }' "$root/etc/passwd"
}
# osbcadmin is in no group but its own.
no_groups() { ! awk -F: '{ n = split($4, m, ","); for (i = 1; i <= n; i++) if (m[i] == "osbcadmin") print $1 }' "$root/etc/group" | grep -q .; }
home_is_empty() { [ -d "$root/usr/share/osbc/console-home" ] && [ -z "$(ls -A "$root/usr/share/osbc/console-home")" ] && [ ! -e "$root/home/osbcadmin" ]; }
no_way_to_root() {
    [ ! -e "$root/usr/bin/sudo" ] && [ ! -e "$root/etc/sudoers" ] && [ -z "$(ls -A "$root/etc/sudoers.d" 2>/dev/null)" ] || return 1
    # programs with the right of their owner or group: the check of a password and the start of a service by the message bus, and no other
    ! find "$root/usr" "$root/opt" "$root/srv" "$root/etc" "$root/var" -xdev -type f -perm /6000 ! -name unix_chkpwd ! -name dbus-daemon-launch-helper 2>/dev/null | grep -q .
}
masked() { [ "$(readlink "$root/etc/systemd/system/$1" 2>/dev/null)" = /dev/null ]; }
no_shell_at_boot() {
    masked debug-shell.service && masked ctrl-alt-del.target || return 1
    for u in emergency rescue; do
        grep -qx 'ExecStart=' "$root/etc/systemd/system/$u.service.d/90-osbc-console.conf" 2>/dev/null || return 1
    done
    grub_cfg_has ' rd.shell=0 ' && grub_cfg_has 'rd.emergency=reboot' &&
        ! find "$root/etc/systemd/system" "$root/usr/lib/systemd/system" -path '*getty*' -name '*.conf' -exec grep -l -- '--autologin\|-a ' {} + 2>/dev/null | grep -q .
}
# A name with no password: the entry starts by itself, and there is nothing to type that would let somebody edit it.
boot_menu_locked() {
    grub_cfg_has '^set superusers="nobody"$' && ! grub_cfg_has 'password' && ! grep '^menuentry ' "$root/boot/grub2/grub.cfg" | grep -qv -- ' --unrestricted '
}
sysrq_off() { grep -qx 'kernel.sysrq = 0' "$root/etc/sysctl.d/99-osbc-console.conf" 2>/dev/null; }
guest_agent_limited() {
    f="$root/etc/systemd/system/qemu-guest-agent.service.d/90-osbc-console.conf"
    grep -q '^ExecStart=/usr/bin/qemu-ga .*--allow-rpcs=' "$f" 2>/dev/null && ! grep '^ExecStart=' "$f" | grep -Eq 'exec|file|password|ssh'
}
console_ready() {
    enabled_at_boot osbc-console.socket && enabled_at_boot osbc-console-keys.path && enabled_at_boot osbc-console-keys.service && enabled_at_boot osbc-console-wait.timer && enabled_at_boot osbc-console-clean.timer && enabled_at_boot osbc-console-boot.service && enabled_at_boot osbc-console-lockdown-again.service &&
        [ -x "$root/usr/sbin/osbc-console" ] && [ -x "$root/usr/libexec/osbc-console-helper" ]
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
    out=$(chroot "$root" /usr/sbin/sshd -T -C user=osbcadmin,host=localhost,addr=127.0.0.1 -o HostKey=/var/tmp/hostkey 2>/dev/null)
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
        { [ "$test_image" = 1 ] || printf '%s\n' "$eff" | grep -qx 'permitrootlogin no'; } &&
        { [ "$test_image" = 1 ] || [ "$(printf '%s\n' "$eff" | grep '^allowusers ')" = 'allowusers osbcadmin' ]; } &&
        printf '%s\n' "$eff" | grep -qx 'authorizedkeysfile /etc/osbc-console/authorized_keys' &&
        printf '%s\n' "$eff" | grep -qx 'disableforwarding yes' &&
        printf '%s\n' "$eff" | grep -qx 'permituserrc no' &&
        printf '%s\n' "$eff" | grep -qx 'permituserenvironment no' &&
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
check "the image is a release, or a test image that the caller asked for (OSBC_TEST_ACCESS)" right_kind_of_image
check "the login names the product alone, and its version on the screen only" names_the_product_alone
check "the first start reads the hypervisor's drive and grows the root file system" first_start_units
check "cloud-init, which runs what a drive names, is not installed" no_cloud_init
check "the console of the SBC runs at boot" console_ready
check "osbcadmin has the console, and no other account has a shell" only_the_console
check "osbcadmin is in no group" no_groups
check "the home of osbcadmin is empty" home_is_empty
check "there is no sudo, and no program with the right to become another user" no_way_to_root
check "no shell at boot: debug, emergency, rescue, autologin" no_shell_at_boot
check "the boot menu cannot be edited and starts without a password" boot_menu_locked
check "SysRq is off" sysrq_off
check "the guest agent runs nothing, writes no file and sets no password or key" guest_agent_limited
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

# ---- the kept release (docs/UPGRADE.md) ----
# An upgrade is refused without a verified copy of the release that runs, so a disk without one could never be upgraded. The build keeps it (build.sh) as the
# installer of the ISO does; the signature was checked there. Asked of a written disk only: the image that goes on the ISO has none, its installer makes it.
kept_owner=0
kept_packages="osbc kamailio kamailio-http_client kamailio-tls ngcp-rtpengine ngcp-rtpengine-kmod-src
    osbc-ffmpeg-libs spandsp bcg729 libtiff libjpeg-turbo libwebp jbigkit-libs"
# not a link, the trusted user's, and nobody else can write it
kept_trusted() { [ ! -L "$1" ] && [ -n "$(find "$1" -prune -user "$kept_owner" ! -perm -020 ! -perm -002 2>/dev/null)" ]; }
# and nobody else can read or enter it
kept_private() { kept_trusted "$1" && [ -n "$(find "$1" -prune ! -perm -040 ! -perm -010 ! -perm -004 ! -perm -001)" ]; }
kept_release() {
    version=$(rpm --root "$root" -q --qf '%{VERSION}' osbc) || return 1
    [ "$version" != 0.0.0 ] || return 0 # a development build, which is never upgraded
    prev=$root/var/lib/osbc-upgrade/previous
    for p in "$root/var/lib/osbc-upgrade" "$prev" "$prev/repo" "$prev/manifest.json" "$prev/manifest.json.sig"; do
        kept_private "$p" || return 1
    done
    kept_trusted "$root/etc/osbc/upgrade-keys" && kept_trusted "$root/etc/osbc/upgrade-keys/release.pub" || return 1
    # that key and no other is trusted
    [ "$(ls -A "$root/etc/osbc/upgrade-keys")" = release.pub ] || return 1
    # written by an upgrade only: with it the kept copy is taken by its hash and its signature is not checked
    [ ! -e "$prev/accepted-sha256" ] && [ ! -L "$prev/accepted-sha256" ] || return 1
    # a disk of a release (the packages of a test build are 0.test) keeps no test medium
    release=$(rpm --root "$root" -q --qf '%{RELEASE}' osbc) || return 1
    [ "$release" = 0.test ] || ! grep -q '"test"[[:space:]]*:[[:space:]]*true' "$prev/manifest.json" || return 1
    # the packages of the product and the libraries of its media relay (internal/upgrade: a test compares the lists), each once and the very one that is installed
    kept=
    for f in "$prev"/repo/*.rpm; do
        kept_private "$f" || return 1
        want=$(rpm -qp --nosignature --qf '%{NAME} %{SHA256HEADER}' "$f") || return 1
        [ "$(rpm --root "$root" -q --qf '%{NAME} %{SHA256HEADER}' "${want%% *}")" = "$want" ] || return 1
        kept="$kept ${want%% *}"
    done
    # shellcheck disable=SC2086 # one word for each name
    [ "$(printf '%s\n' $kept | LC_ALL=C sort)" = "$(printf '%s\n' $kept_packages | LC_ALL=C sort)" ]
}
# ---- end of the kept release ----

if [ -n "$disk" ]; then
    echo "disk: $disk"
    check "the release that runs is kept for the way back of its first upgrade, signed packages and public key" kept_release
    check "the disk is GPT: BIOS boot partition, Linux root partition, no EFI partition" disk_layout
    check "the root partition is labelled osbc-root" root_partition_label
    check "the root partition is xfs" root_partition_xfs
    check "the MBR carries GRUB's boot code" mbr_boot_code
    check "every file under the root carries the SELinux label the policy gives it" selinux_labels
fi

[ "$test_image" = 0 ] || echo "*** TEST IMAGE: root can log in. It must never be released and never carry real calls. ***"
echo "checks: $checks, failed: $failed"
[ "$failed" -eq 0 ]
