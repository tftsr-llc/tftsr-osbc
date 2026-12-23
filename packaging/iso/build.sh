#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Makes the installer ISO of a release, after `make appliance-image osbc-rpm` with the same OSBC_VERSION and OSBC_RELEASE_DATE (make iso does it all):
#
#   OSBC_VERSION=X.Y.Z OSBC_RELEASE_DATE=YYYY-MM-DD OSBC_MIN_FROM=X.Y.Z RELEASE_PUB=FILE  SIGN_KEY=FILE | SIGN_VAULT_KEY=MOUNT/KEY  sh packaging/iso/build.sh
#
# The ISO and its SHA-256 are written to packaging/iso/out/. The build of the ISO checks the medium with the public key, as the installer will.
set -eu
unset CDPATH
die() { echo "iso/build.sh: $*" >&2; exit 1; }
cd "$(dirname "$0")/../.."
: "${OSBC_VERSION:?}" "${OSBC_RELEASE_DATE:?}" "${OSBC_MIN_FROM:?}" "${RELEASE_PUB:?the public key the hosts will trust}"
[ -n "${SIGN_KEY:-}${SIGN_VAULT_KEY:-}" ] || die "SIGN_KEY (a file) or SIGN_VAULT_KEY (MOUNT/KEY) signs the medium"
out=packaging/iso/out
rm -rf "$out"
mkdir -p "$out/medium/repo"
cp "$RELEASE_PUB" "$out/release.pub"
build() { docker build -q --platform linux/amd64 --network=none "$@"; }

build --target installer-export --output "type=local,dest=$out" \
    --build-arg OSBC_RELEASE=1 --build-arg "OSBC_VERSION=$OSBC_VERSION" --build-arg "OSBC_RELEASE_DATE=$OSBC_RELEASE_DATE" -f packaging/sbc/Containerfile .
build --target repo --output "type=local,dest=$out/medium/repo" -f packaging/iso/Containerfile packaging
[ -f "$out/medium/repo/osbc-$OSBC_VERSION-1.el9.x86_64.rpm" ] || [ -f "$out/medium/repo/osbc-$OSBC_VERSION-1.x86_64.rpm" ] || die "the package osbc is not the version $OSBC_VERSION"

go run ./cmd/osbc-upgrade-sign manifest -iso "$out/medium" -version "$OSBC_VERSION" -min-from "$OSBC_MIN_FROM" -arch x86_64 -released "$OSBC_RELEASE_DATE"
if [ -n "${SIGN_VAULT_KEY:-}" ]; then
    go run ./cmd/osbc-upgrade-sign sign -iso "$out/medium" -vault-key "$SIGN_VAULT_KEY" -pub "$RELEASE_PUB"
else
    go run ./cmd/osbc-upgrade-sign sign -iso "$out/medium" -key "$SIGN_KEY"
fi

build --target iso --output "type=local,dest=$out" -f packaging/iso/Containerfile packaging
mv "$out/osbc.iso" "$out/osbc-$OSBC_VERSION.iso"
sed "s/osbc\.iso/osbc-$OSBC_VERSION.iso/" "$out/osbc.iso.sha256" > "$out/osbc-$OSBC_VERSION.iso.sha256"
rm "$out/osbc.iso.sha256"
ls -l "$out"
