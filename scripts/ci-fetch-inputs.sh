#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Fetches a build input from the owner's Harbor BY DIGEST (docs/BUILD-INPUTS.md): `modules` unpacks the Go module tree into ./vendor,
# `tools` unpacks golangci-lint and govulncheck and puts them on the PATH of the following steps. It only pulls: the owner pushes.
# The credentials are the read-only robot's, in HARBOR_PULL_USER and HARBOR_PULL_PASSWORD (repository secrets).
# The digests are read from packaging/modules.digest and packaging/tools.digest (OSBC_PACKAGING names another folder, for tests).
set -eu

what=${1:-}
here=$(cd "$(dirname "$0")/.." && pwd)
pk=${OSBC_PACKAGING:-$here/packaging}
doc="docs/BUILD-INPUTS.md"

die() { echo "ci-fetch-inputs: $*" >&2; exit 1; }
value() { sed -n "s/^$1=//p" "$2" | head -n 1; }

case "$what" in
modules) file=$pk/modules.digest; key=go_sum ;;
tools) file=$pk/tools.digest; key=tools_sum ;;
rpms) file=$pk/rpms.digest; key=rpms_lock; lockfile=$pk/rpms.lock ;;
rtpengine-src | kamailio-src) file=$pk/$what.digest; key=src_lock; lockfile=$pk/$what.lock ;;
ffmpeg-src) file=$pk/ffmpeg-src.digest; key=src_lock; lockfile=$pk/ffmpeg-src.lock ;;
*) die "usage: ci-fetch-inputs.sh modules|tools|rpms|rtpengine-src|ffmpeg-src|kamailio-src" ;;
esac
[ -f "$file" ] || die "$file is missing ($doc)"
digest=$(value digest "$file")
image=$(value image "$file")
want=$(value "$key" "$file")
case "$image" in harbor.tftsr.com/osbc-build/*) ;; *) die "$file names the image \"$image\": only harbor.tftsr.com/osbc-build/ is allowed (the credentials are sent to that host only)" ;; esac
case "$digest" in
sha256:????????????????????????????????????????????????????????????????) ;;
PENDING | "") die "the $what image digest in $file is PENDING: the owner has to build and push the image and write its digest there. The exact commands are in $doc" ;;
*) die "the digest in $file is not a sha256 digest: $digest" ;;
esac

if [ "$what" = modules ]; then
	have=$(sha256sum "$here/go.sum" | cut -c1-12)
	[ "$have" = "$want" ] || die "go.sum is $have but $file is for $want: the module image is not the one of this go.sum. Build and push a new one and update $file ($doc)"
fi
case "$what" in rpms | rtpengine-src | ffmpeg-src | kamailio-src)
	[ -f "$lockfile" ] || die "$lockfile is missing ($doc)"
	have=$(sha256sum "$lockfile" | cut -c1-12)
	[ "$have" = "$want" ] || die "$(basename "$lockfile") is $have but $file is for $want: the image is not the one of this lock. Build and push a new one and update $file ($doc)" ;;
esac
[ -n "${HARBOR_PULL_USER:-}" ] && [ -n "${HARBOR_PULL_PASSWORD:-}" ] || die "HARBOR_PULL_USER and HARBOR_PULL_PASSWORD are not set: they are the repository secrets of the read-only Harbor robot ($doc)"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
registry=${image%%/*}
repo=${image#*/}
# Only the standard library is needed to build the fetcher, so it runs before any module is available; the proxy stays off.
(cd "$here" && GOFLAGS=-mod=readonly GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local go build -trimpath -o "$tmp/osbc-ocitool" ./cmd/osbc-ocitool)

if [ "$what" = modules ]; then
	[ ! -e "$here/vendor" ] || die "$here/vendor exists already: the module tree comes from Harbor only"
	"$tmp/osbc-ocitool" fetch -registry "$registry" -repo "$repo" -digest "$digest" -dest "$tmp/m"
	cmp "$tmp/m/go.sum" "$here/go.sum" || die "the module image holds another go.sum than the repository's"
	cmp "$tmp/m/go.mod" "$here/go.mod" || die "the module image holds another go.mod than the repository's"
	mv "$tmp/m/vendor" "$here/vendor"
	echo "go modules: vendor/ from $image@$digest"
elif [ "$what" = rpms ]; then
	dest=${OSBC_RPMS_DIR:-${RUNNER_TEMP:-$tmp}/osbc-rpms}
	"$tmp/osbc-ocitool" fetch -registry "$registry" -repo "$repo" -digest "$digest" -dest "$dest"
	# the snapshot is the one of this lock: the lock, and every RPM with its sha256, and nothing else
	cmp "$dest/rpms.lock" "$lockfile" || die "the snapshot image holds another rpms.lock than the repository's"
	body=$(grep -v '^[[:space:]]*#' "$lockfile" | grep -v '^[[:space:]]*$' | LC_ALL=C sort)
	have=$(cd "$dest/repo" && for f in *.rpm; do printf '%s %s\n' "${f%.rpm}" "$(sha256sum "$f" | cut -d' ' -f1)"; done | LC_ALL=C sort)
	[ "$have" = "$body" ] || die "the RPMs of the snapshot image are not those of rpms.lock (a missing, an extra or a changed file)"
	echo "rpms: $(printf '%s\n' "$body" | wc -l | tr -d ' ') RPMs of $image@$digest, every one as locked"
elif [ "$what" = rtpengine-src ] || [ "$what" = kamailio-src ]; then
	dest=${OSBC_SRC_DIR:-${RUNNER_TEMP:-$tmp}/osbc-$what}
	"$tmp/osbc-ocitool" fetch -registry "$registry" -repo "$repo" -digest "$digest" -dest "$dest"
	[ "$(cat "$dest/COMMIT")" = "$(sed -n 's/^commit=//p' "$lockfile")" ] || die "the source image is not of the locked commit"
	tree=$(cd "$dest/src" && find . -type f | LC_ALL=C sort | while read -r f; do printf '%s %s %s\n' "$(sha256sum < "$f" | cut -d' ' -f1)" "$([ -x "$f" ] && echo x || echo -)" "$f"; done | sha256sum | cut -d' ' -f1)
	[ "$tree" = "$(sed -n 's/^tree_sha256=//p' "$lockfile")" ] || die "the source image's tree is not the locked one"
	echo "$what: $image@$digest, commit and tree as locked"
elif [ "$what" = ffmpeg-src ]; then
	dest=${OSBC_FFMPEG_DIR:-${RUNNER_TEMP:-$tmp}/osbc-ffmpeg-src}
	"$tmp/osbc-ocitool" fetch -registry "$registry" -repo "$repo" -digest "$digest" -dest "$dest"
	ver=$(value version "$lockfile")
	[ "$(sha256sum < "$dest/ffmpeg-$ver.tar.xz" | cut -d' ' -f1)" = "$(value sha256 "$lockfile")" ] || die "the source image's tarball is not the locked one"
	echo "ffmpeg-src: $image@$digest, the locked tarball"
else
	dest=${OSBC_TOOLS_DIR:-${RUNNER_TEMP:-$tmp}/osbc-tools}
	"$tmp/osbc-ocitool" fetch -registry "$registry" -repo "$repo" -digest "$digest" -dest "$dest"
	[ "$(cat "$dest/TOOLS_SUM")" = "$want" ] || die "the tools image was made from other tools/go.mod and go.sum than the repository's"
	[ -x "$dest/bin/golangci-lint" ] && [ -x "$dest/bin/govulncheck" ] || die "the tools image lacks golangci-lint or govulncheck"
	if [ -n "${GITHUB_PATH:-}" ]; then echo "$dest/bin" >> "$GITHUB_PATH"; fi
	echo "tools: $dest/bin from $image@$digest"
fi
