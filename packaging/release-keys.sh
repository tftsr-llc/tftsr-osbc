#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Refuses a release that would carry a key of development: the license key (anybody can make a license for it) or the test key of support (anybody can open the
# bundles sealed for it). It says nothing when all is well. Every build asks it before it builds: the Makefile, packaging/iso/build.sh, and the stage of
# packaging/sbc/Containerfile that compiles every program.
#
#   OSBC_TEST_RELEASE=1   a test medium: it may carry them, and its name ends in -test
#   SIGN_VAULT_KEY=...    signed with the release key: never a test medium
set -eu
unset CDPATH
cd "$(dirname "$0")/.."
license=internal/license/vendor.pub
support=internal/support/support.pub
test_support=internal/support/testdata/support-test.pub
# the SHA-256 of the development key (internal/license/release_test.go has the same)
development=80d47728e5ca377cc367748f15feea44a9fe4c383f08902503f9a4478cd9f2f5
die() { echo "release-keys.sh: $*" >&2; exit 1; }

if [ "${OSBC_TEST_RELEASE:-}" = 1 ]; then
    [ -z "${SIGN_VAULT_KEY:-}" ] || die "a test medium is not signed with the release key: give SIGN_KEY, or leave OSBC_TEST_RELEASE and OSBC_TEST_ACCESS out"
    exit 0
fi

sum() { if command -v sha256sum > /dev/null 2>&1; then sha256sum; else shasum -a 256; fi | cut -d ' ' -f 1; }
body() { sed -n '/^-----BEGIN PUBLIC KEY-----/,/^-----END PUBLIC KEY-----/p' "$1" | grep -v '^-' | tr -d ' \t\r\n'; }

key=$(tr -d ' \t\r\n' < "$license" | tr A-F a-f) # capitals are the same key
[ -n "$key" ] || die "$license holds no key"
[ "$(printf %s "$key" | sum)" != "$development" ] || die "$license is the development key: anybody can make a license for this build. Put the public key of the vendor there (docs/LICENSING.md)"
id=$(sed -n 's/^Key-Id:[[:space:]]*//p' "$support" | tr -d ' \t\r')
key=$(body "$support" || :)
[ -n "$id" ] && [ -n "$key" ] || die "$support holds no key with a Key-Id"
case "$id" in
    test-*) test_key=1 ;;
    *) test_key= ;;
esac
[ -z "$test_key" ] && [ "$key" != "$(body "$test_support")" ] || die "$support is the test key: anybody can open the support bundles of this build. Put the public key of support there (docs/SUPPORT-BUNDLE.md)"
