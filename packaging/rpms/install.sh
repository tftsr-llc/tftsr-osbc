#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Installs the packages of one or more SETS of packaging/rpms.list into an image, from the snapshot image (docs/BUILD-INPUTS.md section 7)
# and from nothing else: no network, no other repository.
#
#   RUN --mount=type=bind,from=rpms,target=/snap sh /tmp/osbc-rpms/install.sh SET[,SET...] [local-rpm-file...]
#
#   RPMS_CTX   the repository's packaging/ files as copied into the image: rpms.list, rpms.lock, rpm-keys/   (default /tmp/osbc-rpms)
#   RPMS_MNT   where the snapshot image is mounted: repo/ and rpms.lock                                      (default /snap)
#   RPMS_DNF_OPTS  one extra dnf option, e.g. --setopt=tsflags=noscripts (the appliance's kernel)
#   RPMS_STRICT=1 (default): the snapshot must be the one of THIS rpms.lock. 0: the public build, whose snapshot is made from the live
#              repositories (make BUILD_INPUTS=public, not strict, docs/BUILD-INPUTS.md), is checked against its own lock only.
#
# It fails closed: a key that is not pinned in rpm-keys/FINGERPRINTS or has another fingerprint, a snapshot of another lock, an unknown set, a
# package that does not verify against the pinned keys (dnf gpgcheck=1), and, after the install, any package that is new or changed in the
# image and not in the lock (the packages of the local files you name are the one exception).
set -eu

ctx=${RPMS_CTX:-/tmp/osbc-rpms}
mnt=${RPMS_MNT:-/snap}
repodir=${RPMS_REPO_DIR:-/etc/yum.repos.d}
strict=${RPMS_STRICT:-1}
die() { echo "install.sh: $*" >&2; exit 1; }

case $strict in 0 | 1) ;; *) echo "install.sh: RPMS_STRICT is 0 or 1, not \"$strict\"" >&2; exit 1 ;; esac
[ $# -ge 1 ] || die "usage: install.sh SET[,SET...] [local-rpm-file...]"
sets=$1
shift

# 1. The sets: every one is in the list.
specs=
for s in $(printf '%s' "$sets" | tr ',' ' '); do
	got=$(awk -v s="$s" '$1==s{print $2}' "$ctx/rpms.list")
	[ -n "$got" ] || die "the set \"$s\" is not in rpms.list"
	specs="$specs $got"
done

# 2. The keys: pinned by fingerprint, all of them listed, none unlisted.
keydir=$ctx/rpm-keys
keyurls=
for f in "$keydir"/*; do
	b=$(basename "$f")
	[ "$b" = FINGERPRINTS ] && continue
	want=$(grep -v '^[[:space:]]*#' "$keydir/FINGERPRINTS" | awk -v f="$b" '$1==f{print $2}')
	SUM=$(grep -v '^[[:space:]]*#' "$keydir/FINGERPRINTS" | awk -v f="$b" '$1==f{print $3}')
	have=$(sha256sum < "$f" | cut -d' ' -f1)
	[ "$have" = "$SUM" ] || die "$b is not the pinned file (sha256 $have, pinned $SUM)"
	[ "$(gpg --show-keys --with-colons "$f" | grep -c '^pub:')" = 1 ] || die "$b must hold exactly one public key"
	[ -n "$want" ] || die "the key file $b is not pinned in FINGERPRINTS: a key that is not pinned is not trusted"
	got=$(gpg --show-keys --with-colons "$f" | awk -F: '/^pub/{p=1;next} p&&/^fpr/{print $10; exit}')
	[ "$got" = "$want" ] || die "$b has the fingerprint $got, not the pinned $want"
	keyurls="$keyurls file://$f"
done
[ -n "$keyurls" ] || die "no key files in $keydir"

# 3. The snapshot is the one of this lock.
[ -s "$mnt/rpms.lock" ] || die "$mnt/rpms.lock is missing: the snapshot image is not mounted at $mnt"
if [ "$strict" = 1 ]; then
	[ "$(sha256sum < "$mnt/rpms.lock")" = "$(sha256sum < "$ctx/rpms.lock")" ] || die "the snapshot image holds another rpms.lock than the repository's: build and push the snapshot of this lock and pin its digest in packaging/rpms.digest (docs/BUILD-INPUTS.md)"
	lock=$ctx/rpms.lock
else
	lock=$mnt/rpms.lock
fi

# 4. The install: from the snapshot repository only, every package checked against the pinned keys.
for f in "$keydir"/*; do [ "$(basename "$f")" = FINGERPRINTS ] || rpm --import "$f"; done
rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' | sort > /tmp/osbc-rpms-before
repofile=$repodir/osbc-snapshot.repo
trap 'rm -f "$repofile" /tmp/osbc-rpms-before /tmp/osbc-rpms-after /tmp/osbc-rpms-new' EXIT
cat > "$repofile" <<EOR
[osbc-snapshot]
name=OSBC RPM snapshot (docs/BUILD-INPUTS.md)
baseurl=file://$mnt/repo
enabled=1
gpgcheck=1
repo_gpgcheck=0
gpgkey=$keyurls
metadata_expire=never
skip_if_unavailable=False
EOR
# shellcheck disable=SC2086 # one word per package
dnf -y --disablerepo='*' --enablerepo=osbc-snapshot --setopt=install_weak_deps=False ${RPMS_DNF_OPTS:-} install $specs "$@"
dnf clean all
rm -rf /var/cache/dnf

# 5. What the install changed is in the lock.
rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' | sort > /tmp/osbc-rpms-after
comm -13 /tmp/osbc-rpms-before /tmp/osbc-rpms-after > /tmp/osbc-rpms-new
for f in "$@"; do
	case "$f" in *.rpm) rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' "$f" >> /tmp/osbc-rpms-new.local ;; esac
done
local=/tmp/osbc-rpms-new.local
[ -f "$local" ] || : > "$local"
bad=$(awk 'FNR==NR{ok[$1]=1; next} !($0 in ok){print}' "$lock" /tmp/osbc-rpms-new | grep -vxFf "$local" || true)
rm -f "$local"
[ -z "$bad" ] || die "installed, but not in rpms.lock: $(printf '%s' "$bad" | tr '\n' ' ')"
echo "install.sh: set(s) $sets installed from the snapshot ($(wc -l < /tmp/osbc-rpms-new) packages new or changed, all in the lock)"
