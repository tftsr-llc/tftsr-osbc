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
# OSBC_TEST_ACCESS=1: the appliance was built as a test image, in which root can log in (make appliance-image OSBC_TEST_ACCESS=1). It is never signed with the key of the releases.
test_image=${OSBC_TEST_ACCESS:-0}
case "$test_image" in 0 | 1) ;; *) die "OSBC_TEST_ACCESS is 0 or 1, not $test_image" ;; esac
[ "$test_image" = 0 ] || [ -z "${SIGN_VAULT_KEY:-}" ] || die "a test image is not signed with the key of the releases: use SIGN_KEY"
[ "$test_image" = 0 ] || OSBC_TEST_RELEASE=1 # either switch makes a test medium: its name and its manifest say so
[ -n "${SIGN_VAULT_KEY:-}" ] || OSBC_TEST_RELEASE=1 # signed with a key in a file: not a release
OSBC_TEST_RELEASE=${OSBC_TEST_RELEASE:-}
OSBC_TEST_RELEASE="$OSBC_TEST_RELEASE" SIGN_VAULT_KEY="${SIGN_VAULT_KEY:-}" sh packaging/release-keys.sh
out=packaging/iso/out
rm -rf "$out"
mkdir -p "$out/medium/repo"
# The MIB modules, for the monitoring system of the customer. A release, which is what the key in the Vault signs, is refused with the enterprise number that is
# reserved for documentation; a test medium is not.
documentation_number=
[ -n "${SIGN_VAULT_KEY:-}" ] || documentation_number=allowed
go run ./cmd/osbc-snmp mibs -dir "$out/medium/mibs" ${SIGN_VAULT_KEY:+-release}
cp "$RELEASE_PUB" "$out/release.pub"
build() { docker build -q --platform linux/amd64 --network=none "$@"; }
# One image is checked, compared with the packages and put on the ISO: a tag can move between the three.
image=$(docker image inspect --format '{{.Id}}' osbc-appliance:dev)
if [ "$OSBC_TEST_RELEASE" != 1 ]; then
    labels=$(docker image inspect --format '{{index .Config.Labels "com.tftsr.osbc.release"}}|{{index .Config.Labels "com.tftsr.osbc.test"}}' "$image")
    [ "$labels" = "1|" ] || die "the image osbc-appliance:dev is not one of a release: run make iso, which builds it"
fi
pinned=osbc-appliance:iso-$(printf '%s' "${image#sha256:}" | cut -c1-16)
docker tag "$image" "$pinned"

# The checks of the appliance on the very system that goes on the ISO (/.dockerenv is the running container's and is looked for in the image by the Containerfile; /proc is for an emulated x86-64; as a child of the container's first process: the script wants a mount namespace of its own): the container's own root, without what the engine mounts over it.
tar -cf - packaging scripts internal/hygiene go.mod 2>/dev/null | docker run --rm -i --cap-add SYS_ADMIN --security-opt apparmor=unconfined --security-opt seccomp=unconfined --platform linux/amd64 --network none --env "OSBC_TEST_ACCESS=$test_image" -e "OSBC_DOCUMENTATION_NUMBER=$documentation_number" --entrypoint /bin/sh "$pinned" -c \
    'mkdir -p /run/chk/src /run/chk/root && tar -xf - -C /run/chk/src && rm -f /.dockerenv && mount --bind / /run/chk/root && mount --bind /proc /run/chk/root/proc && { sh /run/chk/src/packaging/appliance/check-appliance.sh /run/chk/root; rc=$?; exit $rc; }' > "$out/check.log" 2>&1 ||
    { grep -v '^ok' "$out/check.log" | tail -n 20 >&2; die "the image does not pass the checks of the appliance ($out/check.log)"; }

build --target installer-export --output "type=local,dest=$out" \
    --build-arg OSBC_RELEASE=1 --build-arg "OSBC_TEST_RELEASE=$OSBC_TEST_RELEASE" --build-arg "OSBC_VERSION=$OSBC_VERSION" --build-arg "OSBC_RELEASE_DATE=$OSBC_RELEASE_DATE" -f packaging/sbc/Containerfile .
build --target repo --build-arg "APPLIANCE_IMAGE=$pinned" --output "type=local,dest=$out/medium/repo" -f packaging/iso/Containerfile packaging
package_release=1
[ "$OSBC_TEST_RELEASE" != 1 ] || package_release=0.test
[ "$(cd "$out/medium/repo" && echo osbc-[0-9]*.rpm)" = "osbc-$OSBC_VERSION-$package_release.x86_64.rpm" ] || die "the package osbc is not osbc-$OSBC_VERSION-$package_release"

test_mark=
[ "$OSBC_TEST_RELEASE" != 1 ] || test_mark=-test # in the manifest too: the release key refuses it, and so does a host that runs a release
# shellcheck disable=SC2086 # one word or none
go run ./cmd/osbc-upgrade-sign manifest -iso "$out/medium" -version "$OSBC_VERSION" -min-from "$OSBC_MIN_FROM" -arch x86_64 -released "$OSBC_RELEASE_DATE" $test_mark
if [ -n "${SIGN_VAULT_KEY:-}" ]; then
    go run ./cmd/osbc-upgrade-sign sign -iso "$out/medium" -vault-key "$SIGN_VAULT_KEY" -pub "$RELEASE_PUB"
else
    go run ./cmd/osbc-upgrade-sign sign -iso "$out/medium" -key "$SIGN_KEY"
fi

build --target iso --build-arg "APPLIANCE_IMAGE=$pinned" --output "type=local,dest=$out" -f packaging/iso/Containerfile packaging
name=osbc-$OSBC_VERSION.iso
[ "$OSBC_TEST_RELEASE" != 1 ] || name=osbc-$OSBC_VERSION-test.iso # signed with a key in a file: not a release
mv "$out/osbc.iso" "$out/$name"
sed "s/osbc\.iso/$name/" "$out/osbc.iso.sha256" > "$out/$name.sha256"
rm "$out/osbc.iso.sha256"
docker rmi "$pinned" > /dev/null # the tag alone
ls -l "$out"
