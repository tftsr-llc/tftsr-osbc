#!/bin/sh
# Builds the appliance disk from the product image. Containerfile in this directory adds the boot layer to the product image (the product
# is not rebuilt here); the file system of that image is then written to a GPT disk (a BIOS boot partition and an xfs root labelled
# osbc-root), GRUB is installed in the MBR, the SELinux labels are set from the policy of the image, and the result is converted to qcow2.
# The checks of check-appliance.sh run before the disk is written and again after it.
#
#   sudo sh packaging/appliance/build.sh
#
# Outputs, in OUT_DIR:
#   IMAGE_NAME.qcow2           the disk
#   IMAGE_NAME.qcow2.sha256    its checksum (sha256sum -c)
#   IMAGE_NAME.packages.txt    every package of the image (rpm -qa)
#   IMAGE_NAME.kernel          the kernel the boot entry names
#   IMAGE_NAME.kernel-module  the kernel module of the media relay: its SHA-256, the kernel it is built for and its source package
#
# A disk of a release, or of a test build with a version, also keeps its own signed release for the way back of its first upgrade (docs/UPGRADE.md): run `make iso`
# with the same OSBC_VERSION and OSBC_RELEASE_DATE first, which leaves the signed medium, the public key and osbc-installer in packaging/iso/out.
#
# Needs root on a Linux x86_64 host with the tools of the check (cpio, zstd, xz, gzip, ssh-keygen, od, cmp, awk and the core utilities)
# and unshare, losetup, sfdisk, mkfs.xfs, mount, chroot, qemu-img, setfiles, blkid, rpm, and a container engine that holds the product
# image (run `make sbc-image` first). Environment:
#   PRODUCT_IMAGE     the product image (default osbc-sbc:dev)
#   CONTAINER_ENGINE  docker or podman (default docker)
#   DISK_SIZE         the virtual size of the disk (default 8G; the root file system grows to it at first boot)
#   OUT_DIR           where the outputs go (default packaging/appliance/out); a symbolic link in its path is refused
#   IMAGE_NAME        the base name of the outputs (default osbc-appliance); one that is not made of a release ends in -test
#   ISO_OUT           where `make iso` of the same build left its outputs (default packaging/iso/out)
#   RELEASE_PUB       for a disk of a release, required: the public key its hosts will trust, as given to `make iso` (sudo needs it on its command line)
#   OSBC_TEST_ACCESS   1 makes a TEST IMAGE, in which root can log in over SSH: for tests alone, never for calls. The names of its outputs end in -test
unset CDPATH
set -eu

die() {
    echo "build.sh: $*" >&2
    exit 1
}

[ "$(id -u)" -eq 0 ] || die "run as root: the disk is partitioned, mounted and loop-mounted"

# The build runs in a private mount namespace: the bind mounts it makes (the host's /dev, /proc and /sys inside the root) then exist
# only here, and no cleanup can reach the host's files through them. The namespace is checked, not taken from the environment: a
# process still in PID 1's mount namespace is re-executed under unshare, once; if it is still there after that, the build is refused.
if [ "$(readlink /proc/self/ns/mnt)" = "$(readlink /proc/1/ns/mnt)" ]; then
    [ -z "${OSBC_APPLIANCE_NS:-}" ] || die "still in the host's mount namespace after unshare: refusing to build"
    command -v unshare >/dev/null 2>&1 || die "unshare is not installed"
    OSBC_APPLIANCE_NS=1 exec unshare --mount --propagation private -- sh "$0" "$@"
fi

here=$(cd "$(dirname "$0")" && pwd)
product=${PRODUCT_IMAGE:-osbc-sbc:dev}
engine=${CONTAINER_ENGINE:-docker}
size=${DISK_SIZE:-8G}
out=${OUT_DIR:-$here/out}
name=${IMAGE_NAME:-osbc-appliance}
iso_out=${ISO_OUT:-$here/../iso/out}
test_image=${OSBC_TEST_ACCESS:-0}
case "$test_image" in
    0) ;;
    1)
        name=$name-test
        echo "*** TEST IMAGE: root can log in to it. It must never be released and never carry real calls. ***" >&2
        ;;
    *) die "OSBC_TEST_ACCESS is 0 or 1, not $test_image" ;;
esac
export OSBC_TEST_ACCESS="$test_image" # check-appliance.sh reads it

[ "$(uname -m)" = x86_64 ] || die "the appliance is x86_64, and this host is $(uname -m)"
for tool in "$engine" unshare losetup sfdisk mkfs.xfs mount umount chroot qemu-img setfiles blkid tar truncate udevadm rpm sha256sum \
    readlink awk mktemp grep sort comm find cmp od gzip xz zstd cpio ssh-keygen; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is not installed"
done

# The work directory is named by its real path, without white space: the mount table lists mount points by path, and the cleanup
# matches them by it.
work_base=$(cd -P "${TMPDIR:-/var/tmp}" && pwd -P) || die "TMPDIR ${TMPDIR:-/var/tmp} is not a directory"
case "$work_base" in
    *[[:space:]]*) die "the work directory $work_base has white space in its path: set TMPDIR to a path without it" ;;
esac

image_id=$("$engine" image inspect --format '{{.Id}}' "$product" 2>/dev/null) || die "no product image $product: run make sbc-image first"
case "$image_id" in
    sha256:*) ;;
    *) image_id="sha256:$image_id" ;;
esac
echo "product image: $product = $image_id"

# A disk with the name of a release is made of a release: that build was refused if it carried a key of development (packaging/release-keys.sh).
labels=$("$engine" image inspect --format '{{index .Config.Labels "com.tftsr.osbc.release"}}|{{index .Config.Labels "com.tftsr.osbc.test"}}' "$image_id") || die "the labels of $product cannot be read"
case "$labels/$name" in
    "1|/"* | *-test) ;;
    *) name="$name-test" ;;
esac
# Only a test build may have the enterprise number that is reserved for documentation (check-appliance.sh), whatever the environment says.
case "$labels" in
    *"|1") OSBC_DOCUMENTATION_NUMBER=allowed ;;
    *) OSBC_DOCUMENTATION_NUMBER= ;;
esac
export OSBC_DOCUMENTATION_NUMBER

# A build with a version can be upgraded, so it keeps its release (below). Asked for now, before anything is built. A development build is never upgraded.
keep_kind=
case "$labels" in
    "1|") keep_kind=release ;;
    "1|1") keep_kind="test" ;;
esac
if [ -n "$keep_kind" ]; then
    for f in osbc-installer release.pub medium/manifest.json medium/manifest.json.sig; do
        [ -f "$iso_out/$f" ] || die "$iso_out/$f is not there: the disk keeps the signed release of its own build. Run make iso with the same OSBC_VERSION first"
    done
fi
# ---- the key of a release ----
# What a disk of a release trusts is named by who builds it, not taken from the folder that also holds the medium: the two must be the same bytes.
key_file=$iso_out/release.pub
if [ "$keep_kind" = release ]; then
    [ -n "${RELEASE_PUB:-}" ] || die "a disk of a release needs RELEASE_PUB, the public key given to make iso"
    cmp -s -- "$RELEASE_PUB" "$iso_out/release.pub" || die "$iso_out/release.pub is not the key of RELEASE_PUB ($RELEASE_PUB)"
    key_file=$RELEASE_PUB
fi
# ---- end of the key of a release ----

# Root writes the outputs: none of them may be a symbolic link, and the directory must be the one it names (no link in its path).
case "$name" in
    */* | "" | .*) die "IMAGE_NAME must be a plain file name, not $name" ;;
esac
if [ -L "$out" ]; then
    die "OUT_DIR $out is a symbolic link: refusing to write through it"
fi
mkdir -p "$out"
phys=$(cd -P "$out" && pwd -P)
logi=$(cd "$out" && pwd)
[ "$phys" = "$logi" ] || die "OUT_DIR $out has a symbolic link in its path: refusing to write through it"
for f in "$name.qcow2" "$name.qcow2.sha256" "$name.packages.txt" "$name.kernel" "$name.kernel-module"; do
    [ ! -L "$out/$f" ] || die "$out/$f is a symbolic link: refusing to write through it"
done

work=$(mktemp -d "$work_base/osbc-appliance.XXXXXX")
work=$(cd -P "$work" && pwd -P)
mnt=$work/root
raw=$work/disk.raw
dev=
cid=
appliance_id=

# mounted_under DIR: true when a mount point is DIR or lies under it (the kernel's own list, of this namespace).
mounted_under() {
    awk -v p="$1" '$5 == p || index($5, p "/") == 1 { found = 1 } END { exit !found }' /proc/self/mountinfo
}

# cleanup runs once, on every exit (the traps are reset first, so INT or TERM does not run it twice). Each failure is reported, and
# a failure makes the build fail.
cleanup() {
    status=${1:-$?}
    trap - EXIT INT TERM HUP
    failed=0
    if mounted_under "$work"; then
        while IFS= read -r m; do
            umount "$m" || { echo "build.sh: cannot unmount $m" >&2; failed=1; }
        done <<MOUNTS
$(awk -v p="$work" 'index($5, p) == 1 { print $5 }' /proc/self/mountinfo | sort -r)
MOUNTS
    fi
    if [ -n "$dev" ]; then
        losetup -d "$dev" || { echo "build.sh: cannot detach $dev" >&2; failed=1; }
        dev=
    fi
    if [ -n "$cid" ]; then
        "$engine" rm -f "$cid" >/dev/null || { echo "build.sh: cannot remove container $cid" >&2; failed=1; }
        cid=
    fi
    if mounted_under "$work"; then
        echo "build.sh: not removing $work: something is still mounted under it" >&2
        failed=1
    elif ! rm -rf --one-file-system "$work"; then
        echo "build.sh: cannot remove $work" >&2
        failed=1
    fi
    if [ "$status" -eq 0 ] && [ "$failed" -ne 0 ]; then
        status=1
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'cleanup 130' INT
trap 'cleanup 143' TERM
trap 'cleanup 129' HUP

mkdir -p "$mnt"

echo "building the boot layer"
# A bare image ID is looked up as a registry name by newer Docker: build on a local tag that names the same image.
product_tag="osbc-product-build:${image_id#sha256:}"
"$engine" tag "$image_id" "$product_tag"
# the tag must name the image that was inspected, not one another process put under the same name in the meantime
[ "$("$engine" image inspect --format '{{.Id}}' "$product_tag")" = "$image_id" ] || die "the tag $product_tag does not name the product image $image_id"
iidfile=$work/image.iid
"$engine" build -q --iidfile "$iidfile" --build-arg "PRODUCT_IMAGE=$product_tag" --build-arg "OSBC_TEST_ACCESS=$test_image" -t "$name:dev" -f "$here/Containerfile" "$here/.." >/dev/null
appliance_id=$(cat "$iidfile")
[ -n "$appliance_id" ] || die "the build did not write an image ID"
cid=$("$engine" create "$appliance_id")
"$engine" export "$cid" > "$work/rootfs.tar"

# The labels are set through the SELinux policy the build host has loaded, so its policy must be the image's: a different version
# would give files labels that the image's policy does not. Update the host (dnf update selinux-policy selinux-policy-targeted).
host_policy=$(rpm -q --qf '%{VERSION}-%{RELEASE}' selinux-policy-targeted 2>/dev/null) || die "selinux-policy-targeted is not installed on the build host"
image_policy=$("$engine" run --rm --entrypoint rpm "$appliance_id" -q --qf '%{VERSION}-%{RELEASE}' selinux-policy-targeted) ||
    die "selinux-policy-targeted is not installed in the image"
[ "$host_policy" = "$image_policy" ] ||
    die "the build host's SELinux policy is $host_policy and the image's is $image_policy: update the host to the image's version"
echo "SELinux policy $image_policy on the host and in the image"

echo "writing the disk ($size, GPT: BIOS boot partition, xfs root)"
truncate -s "$size" "$raw"
printf 'label: gpt\nsize=1MiB, type=21686148-6449-6E6F-744E-656564454649, name="bios"\ntype=4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709, name="root"\n' |
    sfdisk --quiet "$raw"
dev=$(losetup --find --show --partscan "$raw")
udevadm settle
mkfs.xfs -q -L osbc-root "${dev}p2"
mount "${dev}p2" "$mnt"
tar -C "$mnt" -x -p --numeric-owner --xattrs --xattrs-include='*' -f "$work/rootfs.tar"
# The markers of the container engine that exported the image (docker writes /.dockerenv): none may reach the disk.
rm -f "$mnt/.dockerenv" "$mnt/run/.containerenv"

if [ -n "$keep_kind" ]; then
    echo "keeping the signed release for the way back of the first upgrade"
    # as tmpfiles.d has them (the installer has systemd-tmpfiles make them in the new system)
    install -d -m 0700 "$mnt/var/lib/osbc-upgrade"
    install -d -m 0755 "$mnt/etc/osbc/upgrade-keys"
    mkdir -m 0755 "$work/keys"
    cp "$key_file" "$work/keys/release.pub"
    chmod 0644 "$work/keys/release.pub"
    cp "$iso_out/osbc-installer" "$work/osbc-installer"
    chmod 0700 "$work/osbc-installer"
    "$work/osbc-installer" keep "$keep_kind" "$iso_out/medium" "$work/keys" "$mnt" ||
        die "the medium in $iso_out cannot be kept: run make iso again with the same OSBC_VERSION"
else
    echo "a development build: it is never upgraded, and keeps no release"
fi

echo "checking the file system"
sh "$here/check-appliance.sh" "$mnt"

echo "installing GRUB (SeaBIOS)"
mount --bind /dev "$mnt/dev"
mount -t proc proc "$mnt/proc"
mount --bind /sys "$mnt/sys"
chroot "$mnt" grub2-install --target=i386-pc --boot-directory=/boot "$dev"
umount "$mnt/sys"
umount "$mnt/proc"
umount "$mnt/dev"

echo "labelling the file system with the policy's file contexts"
setfiles -r "$mnt" "$mnt/etc/selinux/targeted/contexts/files/file_contexts" "$mnt"

echo "checking the disk"
sh "$here/check-appliance.sh" "$mnt" "$dev"

cp "$mnt/etc/osbc-appliance-packages.txt" "$work/packages.txt"
cp "$mnt/etc/osbc-appliance-kernel" "$work/kernel"
cp "$mnt/etc/osbc-appliance-kernel-module" "$work/kernel-module"

sync
umount "$mnt"
losetup -d "$dev"
dev=

echo "converting to qcow2"
qemu-img convert -f raw -O qcow2 "$raw" "$work/$name.qcow2"
qemu-img check "$work/$name.qcow2"
qemu-img info "$work/$name.qcow2"
for f in "$name.qcow2" "$name.qcow2.sha256" "$name.packages.txt" "$name.kernel" "$name.kernel-module"; do
    [ ! -L "$out/$f" ] || die "$out/$f became a symbolic link during the build"
done
mv -f "$work/$name.qcow2" "$out/$name.qcow2"
cp "$work/packages.txt" "$out/$name.packages.txt"
cp "$work/kernel" "$out/$name.kernel"
cp "$work/kernel-module" "$out/$name.kernel-module"
(cd "$out" && sha256sum "$name.qcow2" > "$name.qcow2.sha256" && sha256sum -c "$name.qcow2.sha256")
echo "built from product image $image_id, kernel $(cat "$out/$name.kernel")"
