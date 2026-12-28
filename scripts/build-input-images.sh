#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Builds the images of build inputs that the owner keeps in Harbor (docs/BUILD-INPUTS.md), reproducibly, and prints their tags
# and digests. It NEVER pushes: the owner does, with the command it prints. CI only pulls them, by digest.
#
#   build-input-images.sh modules [OUTDIR]            /vendor, /go.mod, /go.sum from go.mod and go.sum  -> osbc-gomod:go-<12 hex of go.sum>
#   build-input-images.sh modules --verify DIGEST     checks that the Harbor image DIGEST is what go.sum says: its /go.sum and /go.mod equal
#                                                     the repository's, `go mod verify` passes, its /vendor equals a fresh `go mod vendor`,
#                                                     and DIGEST is the digest this script makes of them (a hand-built image fails the last check)
#   build-input-images.sh tools [OUTDIR]              golangci-lint and govulncheck from tools/go.mod  -> osbc-gotools:tools-<12 hex>-<go version>
#   build-input-images.sh tools --verify DIGEST       checks that rebuilding gives that digest (same Go version: the builds are reproducible)
#
#   build-input-images.sh rpms [OUTDIR]               REFRESH the RPM snapshot (docs/BUILD-INPUTS.md section 7): resolves packaging/rpms.list with its whole
#                                                     dependency closure from Rocky, EPEL and Kamailio inside the pinned Rocky image (Docker, network),
#                                                     checks every RPM's signature against the pinned keys, REWRITES packaging/rpms.lock (review its
#                                                     diff), and makes osbc-rpms:rpms-<12 hex of the lock>
#   build-input-images.sh rpms --verify DIGEST        no upstream access: the Harbor image DIGEST holds exactly the RPMs of packaging/rpms.lock, each with its
#                                                     sha256, each signed by a pinned key, its repository lists exactly them, and DIGEST is the digest this
#                                                     script makes of those files
#   build-input-images.sh rtpengine-src [OUTDIR]      the source of the tag in packaging/rtpengine/Containerfile (ARG RTPENGINE_TAG and RTPENGINE_COMMIT), from
#                                                     git, as a tree; REWRITES packaging/rtpengine-src.lock  -> osbc-rtpengine-src:<tag>
#   build-input-images.sh rtpengine-src --verify DIGEST   the image holds the tree of the lock, and a fresh clone of the tag gives the same tree and commit
#
#   build-input-images.sh ffmpeg-src [OUTDIR]         the FFmpeg release tarball of packaging/rtpengine/Containerfile (ARG FFMPEG_VERSION and FFMPEG_SHA256)
#                                                     from ffmpeg.org, checked against that hash AND its upstream signature (packaging/ffmpeg-key);
#                                                     REWRITES packaging/ffmpeg-src.lock  -> osbc-ffmpeg-src:<version>  (needs curl, gpg and gpgv)
#   build-input-images.sh ffmpeg-src --verify DIGEST  no upstream access: the image holds the locked tarball with a good signature of the pinned key
#   build-input-images.sh kamailio-src [OUTDIR]       the same for Kamailio (packaging/kamailio/Containerfile, ARG KAMAILIO_TAG and KAMAILIO_COMMIT; the tm module
#                                                     is rebuilt from it); REWRITES packaging/kamailio-src.lock  -> osbc-kamailio-src:<tag>
#   build-input-images.sh kamailio-src --verify DIGEST
#
# The image is one uncompressed layer with fixed times, owners and modes and sorted names, so the same inputs give the same digest.
# Needs Go (the version the CI image has), and for --verify the read-only robot in HARBOR_PULL_USER and HARBOR_PULL_PASSWORD.
# This is the only place that may use the Go proxy, on the owner's machine, with every module checked against go.sum
# (and the Go checksum database).
set -eu

what=${1:-}
[ -n "$what" ] || { sed -n '4,29p' "$0" >&2; exit 2; }
shift
verify=
out=
while [ $# -gt 0 ]; do
	case "$1" in
	--verify) verify=${2:-}; [ -n "$verify" ] || { echo "--verify needs a digest" >&2; exit 2; }; shift 2 ;;
	-*) echo "unknown option $1" >&2; exit 2 ;;
	*) out=$1; shift ;;
	esac
done
here=$(cd "$(dirname "$0")/.." && pwd)
# The scratch space is inside the repository folder, not the system temp directory: a container runtime that shares only the home directory with its
# containers (Colima) shows an empty folder for a bind mount from /var/folders, and `rpms --verify` mounts what it fetched. Git ignores it.
mkdir -p "$here/.inputs-tmp"
work=$(mktemp -d "$here/.inputs-tmp/w.XXXXXX")
out=${out:-$work/layout}
arch=${OSBC_ARCH:-amd64}
# A Go older than go.mod asks for the toolchain it names (GOTOOLCHAIN=go1.27.5): that download is the one step that may use the proxy,
# so it is done here once, before the builds that run with GOPROXY=off. The toolchain then comes from the module cache.
GOTOOLCHAIN=${GOTOOLCHAIN:-local}
export GOTOOLCHAIN
GOFLAGS='' GOPROXY=https://proxy.golang.org go version >&2
registry=harbor.tftsr.com
base_image=$(sed -n 's/^ARG ROCKY_IMAGE=//p' "$here/packaging/rpms/Containerfile" | head -n 1)

hex12() { cat "$@" | sha256sum | cut -c1-12; }
tool="$work/osbc-ocitool"
(cd "$here" && GOFLAGS=-mod=readonly GOPROXY=off GOTOOLCHAIN=$GOTOOLCHAIN go build -trimpath -o "$tool" ./cmd/osbc-ocitool)

case "$what" in
modules)
	key=$(hex12 "$here/go.sum")
	tag=go-$key
	repo=osbc-build/osbc-gomod
	fresh=$work/fresh
	mkdir -p "$fresh"
	# go.sum has every hash: a missing or different one fails here (readonly), and so does a module the checksum database disagrees with.
	(cd "$here" && GOFLAGS=-mod=readonly GOPROXY=https://proxy.golang.org GOTOOLCHAIN=$GOTOOLCHAIN go mod vendor -o "$fresh/vendor" && GOFLAGS=-mod=readonly GOPROXY=https://proxy.golang.org GOTOOLCHAIN=$GOTOOLCHAIN go mod verify)
	cp "$here/go.mod" "$here/go.sum" "$fresh/"
	digest=$("$tool" build -root "$fresh" -out "$out" -tag "$tag" -arch "$arch")
	if [ -n "$verify" ]; then
		HARBOR=$work/harbor
		"$tool" fetch -registry "$registry" -repo "$repo" -digest "$verify" -dest "$HARBOR"
		cmp "$HARBOR/go.sum" "$here/go.sum" || { echo "VERIFY FAILED: the image's go.sum is not the repository's" >&2; exit 1; }
		cmp "$HARBOR/go.mod" "$here/go.mod" || { echo "VERIFY FAILED: the image's go.mod is not the repository's" >&2; exit 1; }
		diff -r "$HARBOR/vendor" "$fresh/vendor" >/dev/null || { echo "VERIFY FAILED: the image's /vendor is not what go mod vendor makes from go.sum" >&2; exit 1; }
		[ "$digest" = "$verify" ] || { echo "VERIFY FAILED: the content is right but this script makes $digest of it, not $verify: the image was built another way. Push the image this script makes and pin that digest." >&2; exit 1; }
		echo "VERIFIED $repo@$verify: /go.sum equals the repository's ($key), go mod verify passed, /vendor equals a fresh go mod vendor, and the digest is the one this script makes"
		exit 0
	fi
	;;
tools)
	key=$(hex12 "$here/tools/go.mod" "$here/tools/go.sum")
	gov=$(go env GOVERSION)
	tag=tools-$key-$gov
	repo=osbc-build/osbc-gotools
	stage=$work/stage
	mkdir -p "$stage/bin"
	(cd "$here" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch GOFLAGS=-mod=readonly GOPROXY=https://proxy.golang.org GOTOOLCHAIN=${GOTOOLCHAIN:-local} \
		go build -modfile=tools/go.mod -trimpath -buildvcs=false -o "$stage/bin/" \
		github.com/golangci/golangci-lint/v2/cmd/golangci-lint golang.org/x/vuln/cmd/govulncheck)
	printf '%s\n' "$key" > "$stage/TOOLS_SUM"
	digest=$("$tool" build -root "$stage" -out "$out" -tag "$tag" -arch "$arch")
	if [ -n "$verify" ]; then
		[ "$digest" = "$verify" ] || { echo "VERIFY FAILED: rebuilding gives $digest, not $verify (build with the same Go version: $gov, and OSBC_ARCH=$arch)" >&2; exit 1; }
		echo "VERIFIED $repo@$verify: the rebuild is byte for byte the same"
		exit 0
	fi
	;;
rpms)
	repo=osbc-build/osbc-rpms
	lockfile=$here/packaging/rpms.lock
	if [ -n "$verify" ]; then
		key=$(hex12 "$lockfile")
		tag=rpms-$key
		HARBOR=$work/harbor
		"$tool" fetch -registry "$registry" -repo "$repo" -digest "$verify" -dest "$HARBOR"
		# signatures, sha256 of every RPM, the lock and the repository metadata: in the pinned Rocky image, with no network
		docker run --rm --network=none --platform "linux/$arch" -v "$here/packaging:/ctx:ro" -v "$HARBOR:/snap:ro" "$base_image" sh /ctx/rpms/verify.sh \
			|| { echo "VERIFY FAILED: the image $verify is not the snapshot of packaging/rpms.lock" >&2; exit 1; }
		digest=$("$tool" build -root "$HARBOR" -out "$out" -tag "$tag" -arch "$arch")
		[ "$digest" = "$verify" ] || { echo "VERIFY FAILED: the content is right but this script makes $digest of it, not $verify: the image was built another way. Push the image this script makes and pin that digest." >&2; exit 1; }
		echo "VERIFIED $repo@$verify: the RPMs are those of packaging/rpms.lock ($key), signed by pinned keys, and the digest is the one this script makes"
		exit 0
	fi
	stage=$work/rpms
	docker build --no-cache --pull --platform "linux/$arch" --target export --output "type=local,dest=$stage" -f "$here/packaging/rpms/Containerfile" "$here/packaging" >&2
	cp "$stage/rpms.lock" "$lockfile"
	key=$(hex12 "$lockfile")
	tag=rpms-$key
	digest=$("$tool" build -root "$stage" -out "$out" -tag "$tag" -arch "$arch")
	echo "packaging/rpms.lock rewritten ($(grep -vc '^#' "$lockfile") RPMs, $(du -sh "$stage" | cut -f1)): review its diff before anything is pushed (git diff packaging/rpms.lock)" >&2
	pin=rpms
	;;
rtpengine-src | kamailio-src)
	repo=osbc-build/osbc-$what
	name=${what%-src}
	case "$name" in
	rtpengine) prefix=RTPENGINE; label=RTPEngine; url=https://github.com/sipwise/rtpengine.git ;;
	kamailio) prefix=KAMAILIO; label=Kamailio; url=https://github.com/kamailio/kamailio.git ;;
	esac
	cf=$here/packaging/$name/Containerfile
	tagname=$(sed -n "s/^ARG ${prefix}_TAG=//p" "$cf")
	commit=$(sed -n "s/^ARG ${prefix}_COMMIT=//p" "$cf")
	lockfile=$here/packaging/$what.lock
	[ -n "$tagname" ] && [ -n "$commit" ] || { echo "ARG ${prefix}_TAG and ${prefix}_COMMIT are not in $cf" >&2; exit 1; }
	tag=$tagname
	# the tree of the tag, from a fresh clone: no symlinks (an image holds files and folders only; the one upstream has is docs/overview.md), and a
	# hash of every file with its executable bit
	make_tree() { # DIR
		git clone --quiet --branch "$tagname" "$url" "$work/clone"
		got=$(git -C "$work/clone" rev-parse HEAD)
		[ "$got" = "$commit" ] || { echo "the tag $tagname is commit $got, not $commit: the tag moved, or the Containerfile is wrong" >&2; exit 1; }
		mkdir -p "$1/src"
		git -C "$work/clone" archive --format=tar HEAD | tar -x -C "$1/src"
		(cd "$1/src" && find . -type l | LC_ALL=C sort | sed 's|^\./||') > "$work/symlinks"
		(cd "$1/src" && find . -type l -exec rm {} +)
		printf '%s\n' "$commit" > "$1/COMMIT"
		printf '%s\n' "$tagname" > "$1/TAG"
	}
	tree_hash() { # DIR/src
		(cd "$1" && find . -type f | LC_ALL=C sort | while read -r f; do printf '%s %s %s\n' "$(sha256sum < "$f" | cut -d' ' -f1)" "$([ -x "$f" ] && echo x || echo -)" "$f"; done | sha256sum | cut -d' ' -f1)
	}
	if [ -n "$verify" ]; then
		HARBOR=$work/harbor
		"$tool" fetch -registry "$registry" -repo "$repo" -digest "$verify" -dest "$HARBOR"
		lc=$(sed -n 's/^commit=//p' "$lockfile"); lt=$(sed -n 's/^tree_sha256=//p' "$lockfile")
		[ "$(cat "$HARBOR/COMMIT")" = "$lc" ] && [ "$lc" = "$commit" ] || { echo "VERIFY FAILED: the image's COMMIT is not the locked commit $lc" >&2; exit 1; }
		[ "$(tree_hash "$HARBOR/src")" = "$lt" ] || { echo "VERIFY FAILED: the image's source is not the tree of the lock" >&2; exit 1; }
		fresh=$work/fresh
		make_tree "$fresh"
		[ "$(tree_hash "$fresh/src")" = "$lt" ] || { echo "VERIFY FAILED: a fresh clone of $tagname does not give the locked tree" >&2; exit 1; }
		digest=$("$tool" build -root "$HARBOR" -out "$out" -tag "$tag" -arch "$arch")
		[ "$digest" = "$verify" ] || { echo "VERIFY FAILED: the content is right but this script makes $digest of it, not $verify: the image was built another way. Push the image this script makes and pin that digest." >&2; exit 1; }
		echo "VERIFIED $repo@$verify: the tree is the locked one ($lt), equal to a fresh clone of $tagname at $commit, and the digest is the one this script makes"
		exit 0
	fi
	stage=$work/src
	make_tree "$stage"
	{
		echo "# The $label source image (docs/BUILD-INPUTS.md section 7): the tree of the tag, from git, as files. tree_sha256 is the sha256 of the lines"
		echo "# \"<sha256 of the file> <x if executable, - if not> <path>\" of every file, in byte order of the path. Written by"
		echo "# scripts/build-input-images.sh $what; do not edit by hand."
		echo "tag=$tagname"
		echo "commit=$commit"
		echo "tree_sha256=$(tree_hash "$stage/src")"
		echo "files=$(cd "$stage/src" && find . -type f | wc -l | tr -d ' ')"
		while read -r l; do [ -z "$l" ] || echo "omitted_symlink=$l"; done < "$work/symlinks"
	} > "$lockfile"
	digest=$("$tool" build -root "$stage" -out "$out" -tag "$tag" -arch "$arch")
	pin=$what
	;;
ffmpeg-src)
	repo=osbc-build/osbc-ffmpeg-src
	cf=$here/packaging/rtpengine/Containerfile
	version=$(sed -n 's/^ARG FFMPEG_VERSION=//p' "$cf")
	sha=$(sed -n 's/^ARG FFMPEG_SHA256=//p' "$cf")
	lockfile=$here/packaging/ffmpeg-src.lock
	fpr=FCF986EA15E6E293A5644F10B4322F04D67658D8
	[ -n "$version" ] && [ -n "$sha" ] || { echo "ARG FFMPEG_VERSION and FFMPEG_SHA256 are not in $cf" >&2; exit 1; }
	tag=$version
	tarball=ffmpeg-$version.tar.xz
	# the pinned hash, then a signature of the pinned key and of no other: only the committed key is in this keyring
	check_tarball() { # DIR
		[ "$(sha256sum < "$1/$tarball" | cut -d' ' -f1)" = "$sha" ] || { echo "VERIFY FAILED: $tarball is not the pinned tarball (sha256 $sha)" >&2; exit 1; }
		# gpgv: no agent, no trust database, only the keys of this one keyring
		gpg --batch --no-autostart --yes -o "$work/ffmpeg-key.gpg" --dearmor "$here/packaging/ffmpeg-key/ffmpeg-devel.asc"
		status=$(gpgv --status-fd 1 --keyring "$work/ffmpeg-key.gpg" "$1/$tarball.asc" "$1/$tarball") || { echo "VERIFY FAILED: the signature of $tarball does not verify" >&2; exit 1; }
		# the last field of VALIDSIG is the fingerprint of the primary key
		[ "$(printf '%s\n' "$status" | awk '$2=="VALIDSIG"{print $NF}')" = "$fpr" ] || { echo "VERIFY FAILED: $tarball is not signed by $fpr" >&2; exit 1; }
	}
	if [ -n "$verify" ]; then
		HARBOR=$work/harbor
		"$tool" fetch -registry "$registry" -repo "$repo" -digest "$verify" -dest "$HARBOR"
		[ "$(sed -n 's/^version=//p' "$lockfile")" = "$version" ] && [ "$(sed -n 's/^sha256=//p' "$lockfile")" = "$sha" ] || { echo "VERIFY FAILED: packaging/ffmpeg-src.lock is not of the version and hash of the Containerfile" >&2; exit 1; }
		[ "$(cat "$HARBOR/VERSION")" = "$version" ] || { echo "VERIFY FAILED: the image's VERSION is not $version" >&2; exit 1; }
		check_tarball "$HARBOR"
		digest=$("$tool" build -root "$HARBOR" -out "$out" -tag "$tag" -arch "$arch")
		[ "$digest" = "$verify" ] || { echo "VERIFY FAILED: the content is right but this script makes $digest of it, not $verify: the image was built another way. Push the image this script makes and pin that digest." >&2; exit 1; }
		echo "VERIFIED $repo@$verify: $tarball is the pinned one, signed by $fpr, and the digest is the one this script makes"
		exit 0
	fi
	stage=$work/ffmpeg
	mkdir -p "$stage"
	for f in "$tarball" "$tarball.asc"; do
		curl -fsSL --proto '=https' --tlsv1.2 -o "$stage/$f" "https://ffmpeg.org/releases/$f"
	done
	check_tarball "$stage"
	printf '%s\n' "$version" > "$stage/VERSION"
	{
		echo "# The FFmpeg source image (docs/BUILD-INPUTS.md section 7): the release tarball and its upstream signature, as published. Written by"
		echo "# scripts/build-input-images.sh ffmpeg-src after it checked the signature against packaging/ffmpeg-key; do not edit by hand."
		echo "version=$version"
		echo "sha256=$sha"
		echo "signed_by=$fpr"
	} > "$lockfile"
	digest=$("$tool" build -root "$stage" -out "$out" -tag "$tag" -arch "$arch")
	pin=ffmpeg-src
	;;
*) echo "usage: build-input-images.sh modules|tools|rpms|rtpengine-src|ffmpeg-src|kamailio-src [OUTDIR] | --verify DIGEST" >&2; exit 2 ;;
esac

echo "tag:    $tag"
echo "digest: $digest"
echo "layout: $out"
echo
echo "To publish (the owner, once; this script never pushes):"
echo "  skopeo copy --preserve-digests oci:$out:$tag docker://$registry/$repo:$tag"
case "$what" in modules | tools) pin=$what ;; esac
echo "Then put the digest in packaging/$pin.digest (and, for modules, the Containerfile; for rpms, rtpengine-src, ffmpeg-src and kamailio-src, the Containerfiles and the Makefile: the hygiene tests name what is missing):"
echo "  image=$registry/$repo"
echo "  digest=$digest"
