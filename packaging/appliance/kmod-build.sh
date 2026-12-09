#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Builds the nft_rtpengine kernel module (RTPEngine's in-kernel media forwarding) for one kernel. packaging/appliance/Containerfile runs it
# in the image build, with the source the product image carries (the ngcp-rtpengine-kmod-src package); the same recipe builds it in a test
# container of the same kernel. The source is copied first: the build writes into its directory, and the package's files stay as they are.
#
#   kmod-build.sh KERNEL_RELEASE SOURCE_DIR OUT_DIR
#
#   KERNEL_RELEASE  the release the module is built for, e.g. 5.14.0-741.29.1.el9_9.x86_64; its kernel-devel must be installed
#   SOURCE_DIR      the source, /usr/src/ngcp-rtpengine-kmod-VERSION (the name gives the RTPEngine version)
#   OUT_DIR         receives nft_rtpengine.ko and kernel-release
#   KMOD_KERNELS_DIR (environment, for the tests) replaces /usr/src/kernels
set -eu

die() {
    echo "kmod-build.sh: $*" >&2
    exit 1
}

[ "$#" -eq 3 ] || die "usage: kmod-build.sh KERNEL_RELEASE SOURCE_DIR OUT_DIR"
kver=$1
src=$2
out=$3

case "$kver" in
'' | *[!A-Za-z0-9._+-]*) die "not a kernel release: $kver" ;;
esac
ksrc=${KMOD_KERNELS_DIR:-/usr/src/kernels}/$kver
[ -d "$ksrc/include" ] || die "the kernel-devel of $kver is not installed ($ksrc)"
for f in Makefile gen-rtpengine-kmod-flags nft_rtpengine.c nft_rtpengine.h; do
    [ -f "$src/$f" ] || die "$src has no $f"
done
name=$(basename "$src")
version=${name#ngcp-rtpengine-kmod-}
[ -n "$version" ] && [ "$version" != "$name" ] || die "$src is not a ngcp-rtpengine-kmod-VERSION source"
[ -d "$out" ] || die "$out is not a directory"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -r "$src"/. "$work"/

# KSRC is the kernel the module is built against; KERNELRELEASE names it for the flags script's compile test.
env RTPENGINE_VERSION="$version" make -C "$work" KSRC="$ksrc" KERNELRELEASE="$kver" modules

[ -f "$work/nft_rtpengine.ko" ] || die "the build did not make nft_rtpengine.ko"
vermagic=$(modinfo -F vermagic "$work/nft_rtpengine.ko") || die "modinfo cannot read the module"
case "$vermagic" in
"$kver "*) ;;
*) die "the module was built for '$vermagic', not for $kver" ;;
esac
cp "$work/nft_rtpengine.ko" "$out/nft_rtpengine.ko"
printf '%s\n' "$kver" > "$out/kernel-release"
echo "built nft_rtpengine $version for $kver"
