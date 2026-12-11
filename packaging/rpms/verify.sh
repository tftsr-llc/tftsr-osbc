#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Checks a fetched snapshot image (docs/BUILD-INPUTS.md section 7) inside the pinned Rocky image, for `build-input-images.sh rpms --verify`.
#   /ctx   the repository's packaging/ (rpms.lock, rpm-keys/)          /snap   the fetched image: repo/ and rpms.lock
# It needs no network. It fails when: a key is not pinned or has another fingerprint; /snap/rpms.lock is not /ctx/rpms.lock; the RPMs are not
# exactly those of the lock (a missing, an extra, a changed one); one is unsigned, or signed by a key that is not pinned; or the repository
# metadata does not list exactly the RPMs of the lock.
set -eu
die() { echo "verify.sh: $*" >&2; exit 1; }

keydir=/ctx/rpm-keys
pins=$(grep -v '^[[:space:]]*#' "$keydir/FINGERPRINTS" | grep -v '^[[:space:]]*$')
keydb=$(mktemp -d)
for f in "$keydir"/*; do
	b=$(basename "$f")
	[ "$b" = FINGERPRINTS ] && continue
	want=$(printf '%s\n' "$pins" | awk -v f="$b" '$1==f{print $2}')
	SUM=$(printf '%s\n' "$pins" | awk -v f="$b" '$1==f{print $3}')
	have=$(sha256sum < "$f" | cut -d' ' -f1)
	[ "$have" = "$SUM" ] || die "$b is not the pinned file (sha256 $have, pinned $SUM)"
	[ "$(gpg --show-keys --with-colons "$f" | grep -c '^pub:')" = 1 ] || die "$b must hold exactly one public key"
	[ -n "$want" ] || die "the key file $b is not pinned in FINGERPRINTS"
	got=$(gpg --show-keys --with-colons "$f" | awk -F: '/^pub/{p=1;next} p&&/^fpr/{print $10; exit}')
	[ "$got" = "$want" ] || die "$b has the fingerprint $got, not the pinned $want"
	rpm --dbpath "$keydb" --import "$f"
done

[ "$(sha256sum < /snap/rpms.lock)" = "$(sha256sum < /ctx/rpms.lock)" ] || die "the image's rpms.lock is not the repository's"
body=$(grep -v '^[[:space:]]*#' /ctx/rpms.lock | grep -v '^[[:space:]]*$')
have=$(cd /snap/repo && for f in *.rpm; do printf '%s %s\n' "${f%.rpm}" "$(sha256sum "$f" | cut -d' ' -f1)"; done | LC_ALL=C sort)
[ "$have" = "$(printf '%s\n' "$body" | LC_ALL=C sort)" ] || die "the RPMs of the image are not those of the lock (a missing, an extra or a changed file)"
extra=$(cd /snap/repo && find . -mindepth 1 -not -name "*.rpm" -not -path ./repodata -not -path "./repodata/*" | head -n 3)
[ -z "$extra" ] || die "repo/ holds more than RPMs and repodata: $extra"
extra=$(cd /snap && find . -mindepth 1 -not -path './repo/*' -not -path ./repo -not -name rpms.lock | head -n 3)
[ -z "$extra" ] || die "the image holds more than repo/ and rpms.lock: $extra"
for f in /snap/repo/*.rpm; do
	res=$(rpmkeys --dbpath "$keydb" --checksig "$f" 2>&1) || die "$(basename "$f"): $res"
	case "$res" in *"digests signatures OK"*) ;; *) die "$(basename "$f"): not signed by a pinned key ($res)" ;; esac
done
listed=$(dnf -q --disablerepo='*' --repofrompath=snap,file:///snap/repo --enablerepo=snap --setopt=snap.gpgcheck=0 repoquery --available --qf '%{name}-%{version}-%{release}.%{arch}\n' | grep -v "^$" | LC_ALL=C sort -u)
printf '%s\n' "$body" | awk '{print $1}' | LC_ALL=C sort > /tmp/lock.names
printf '%s\n' "$listed" > /tmp/listed.names
[ "$listed" = "$(cat /tmp/lock.names)" ] || { comm -3 /tmp/lock.names /tmp/listed.names | head -5 >&2; die "the repository metadata does not list exactly the RPMs of the lock (above: the difference)"; }
[ -z "" ] || die "the repository metadata does not list exactly the RPMs of the lock"
[ -z "$(find /snap/repo -mindepth 2 -name '*.rpm')" ] || die "an RPM below repo/ is not at the top level"
if zcat /snap/repo/repodata/*primary.xml.gz | grep -o 'href="[^"]*"' | grep -q '/'; then die "a package location in the metadata has a path"; fi
echo "verify.sh: $(printf '%s\n' "$body" | wc -l) RPMs: every one is in the lock with its sha256, signed by a pinned key, and the repository lists exactly them"
