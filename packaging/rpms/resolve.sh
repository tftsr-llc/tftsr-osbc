#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Makes the RPM snapshot (docs/BUILD-INPUTS.md section 7) inside the pinned Rocky 9 image (packaging/rpms/Containerfile), on the owner's
# machine, when the snapshot is refreshed. This is the ONLY place that reads the upstream repositories (packaging/rpms/upstream).
#
#   /ctx/rpms.list           what the images install (the single source of truth)
#   /ctx/rpm-keys/           the vendor keys and FINGERPRINTS (the keys that may sign an RPM)
#   /ctx/upstream/*.repo     Rocky BaseOS, AppStream, CRB, EPEL and Kamailio
#   /out/repo/               every RPM of the full dependency closure, and the repository metadata (createrepo_c)
#   /out/rpms.lock           name-version-release.arch and sha256 of every RPM, sorted
#
# It FAILS CLOSED: a key that is not pinned, an RPM that is unsigned, signed by another key, or whose digests do not hold, a package of
# another architecture, or a list entry that did not come out, stops it with nothing written.
set -eu

ctx=${RPMS_CTX:-/ctx}
out=${RPMS_OUT:-/out}
die() { echo "resolve.sh: $*" >&2; exit 1; }

# 1. The keys: every key file is listed in FINGERPRINTS and has exactly that fingerprint, and the list names no file that is missing.
keydir=$ctx/rpm-keys
pins=$(grep -v '^[[:space:]]*#' "$keydir/FINGERPRINTS" | grep -v '^[[:space:]]*$')
for f in "$keydir"/*; do
	b=$(basename "$f")
	[ "$b" = FINGERPRINTS ] && continue
	want=$(printf '%s\n' "$pins" | awk -v f="$b" '$1==f{print $2}')
	SUM=$(printf '%s\n' "$pins" | awk -v f="$b" '$1==f{print $3}')
	have=$(sha256sum < "$f" | cut -d' ' -f1)
	[ "$have" = "$SUM" ] || die "$b is not the pinned file (sha256 $have, pinned $SUM)"
	[ "$(gpg --show-keys --with-colons "$f" | grep -c '^pub:')" = 1 ] || die "$b must hold exactly one public key"
	[ -n "$want" ] || die "the key file $b is not pinned in FINGERPRINTS: a key that is not pinned is not trusted"
	[ "$(gpg --show-keys --with-colons "$f" | grep -c '^pub:')" = 1 ] || die "$b must hold exactly one public key"
	got=$(gpg --show-keys --with-colons "$f" | awk -F: '/^pub/{p=1;next} p&&/^fpr/{print $10; exit}')
	[ "$got" = "$want" ] || die "$b has the fingerprint $got, not the pinned $want"
done
printf '%s\n' "$pins" | while read -r b _; do [ -f "$keydir/$b" ] || die "FINGERPRINTS pins $b, which is not there"; done
# the rpm database the signatures are checked against holds ONLY the pinned keys (not whatever the image already trusts)
keydb=$(mktemp -d)
for f in "$keydir"/*; do
	[ "$(basename "$f")" = FINGERPRINTS ] || rpm --dbpath "$keydb" --import "$f"
	[ "$(basename "$f")" = FINGERPRINTS ] || { rpm --import "$f" && cp "$f" /etc/pki/rpm-gpg/; }
done

# 2. The upstream repositories (only these; the image's own repository files are switched off) and the tools of this builder.
cp "$ctx"/upstream/*.repo /etc/yum.repos.d/
dnf="dnf -y --disablerepo=* --enablerepo=rocky-baseos --enablerepo=rocky-appstream --enablerepo=rocky-crb --enablerepo=epel --enablerepo=kamailio-6.1.5 --setopt=install_weak_deps=False --exclude=*.i686 --exclude=linux-firmware"
$dnf install createrepo_c dnf-plugins-core >&2

# 3. The full closure of every set, with the packages the base image already has (--alldeps).
specs=$(grep -v '^[[:space:]]*#' "$ctx/rpms.list" | grep -v '^[[:space:]]*$' | awk '{print $2}' | sort -u)
[ -n "$specs" ] || die "rpms.list names no package"
# Also the latest version of every package the base image has: an install may have to move one of them (a -devel package wants the exact version
# of its library, and dnf then upgrades the installed provider, for example libcurl-minimal) and the image build has no other repository to ask.
# shellcheck disable=SC2046,SC2086 # one word per package
base=$(rpm -qa --qf '%{NAME}\n' | grep -v '^gpg-pubkey$' | sort -u)
# shellcheck disable=SC2086
avail=$($dnf repoquery --qf '%{name}\n' $base | sort -u)
specs=$(printf '%s\n%s\n' "$specs" "$avail" | grep -v '^[[:space:]]*$' | sort -u)
rm -rf "$out/repo"
mkdir -p "$out/repo"
# shellcheck disable=SC2086 # one word per package
$dnf download --resolve --alldeps --destdir "$out/repo" $specs >&2

# 4. Every RPM: x86_64 or noarch, digests good, and signed by a pinned key (a signature that does not verify against the pinned keys, or
#    no signature at all, fails: `rpmkeys --checksig` answers "digests OK" for an unsigned package, so "signatures OK" is required).
n=0
for f in "$out"/repo/*.rpm; do
	[ -e "$f" ] || die "nothing was downloaded"
	n=$((n + 1))
	case "$f" in *.x86_64.rpm | *.noarch.rpm) ;; *) die "$(basename "$f"): only x86_64 and noarch packages go into the snapshot" ;; esac
	res=$(rpmkeys --dbpath "$keydb" --checksig "$f" 2>&1) || die "$(basename "$f"): the signature check failed: $res"
	case "$res" in *"digests signatures OK"*) ;; *) die "$(basename "$f"): not signed by a pinned key ($res)" ;; esac
	# the file name must be the package's own name-version-release.arch (a file name is not evidence)
	nvra=$(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' "$f")
	[ "$(basename "$f")" = "$nvra.rpm" ] || die "$(basename "$f") holds $nvra"
done
echo "resolve.sh: $n RPMs, all signed by a pinned key" >&2

# 5. Every list entry came out (a name, or the exact name-version-release).
for s in $specs; do
	ls "$out"/repo/ | grep -Eq "^$(printf '%s' "$s" | sed 's/[.+]/\\&/g')(-[0-9][^-]*-[^-]*)?\.(x86_64|noarch)\.rpm$|^$(printf '%s' "$s" | sed 's/[.+]/\\&/g')\.(x86_64|noarch)\.rpm$" || die "$s is in rpms.list but the closure holds no such RPM"
done

# 6. The repository, normalised: a fixed revision and timestamp, one worker, the packages in sorted order, fixed file times, so that the same RPMs
#    give the same bytes. (The image's digest is checked by rebuilding the layer from the fetched files, which does not depend on this tool's version.)
find "$out/repo" -name '*.rpm' -exec touch -h -d @0 {} +
ls "$out/repo" | grep '\.rpm$' | LC_ALL=C sort > "$out/pkglist"
(cd "$out/repo" && createrepo_c --quiet --workers 1 --revision 1 --set-timestamp-to-revision --compress-type gz --pkglist "$out/pkglist" .)
rm -f "$out/pkglist"
find "$out/repo" -exec touch -h -d @0 {} +

# 7. The lock: what is in the snapshot, sorted, with no date, so that a pull request diff shows exactly what changed.
{
	echo "# Every RPM of the snapshot image (docs/BUILD-INPUTS.md section 7): name-version-release.arch and the sha256 of the file."
	echo "# Written by packaging/rpms/resolve.sh (scripts/build-input-images.sh rpms); do not edit by hand. Review a change of this file like a change of code."
	(cd "$out/repo" && for f in *.rpm; do printf '%s %s\n' "${f%.rpm}" "$(sha256sum "$f" | cut -d' ' -f1)"; done) | LC_ALL=C sort
} > "$out/rpms.lock"
