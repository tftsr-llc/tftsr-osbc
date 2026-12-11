#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Builds the two images of build inputs that the owner keeps in Harbor (docs/BUILD-INPUTS.md), reproducibly, and prints their tags
# and digests. It NEVER pushes: the owner does, with the command it prints. CI only pulls them, by digest.
#
#   build-input-images.sh modules [OUTDIR]            /vendor, /go.mod, /go.sum from go.mod and go.sum  -> osbc-gomod:go-<12 hex of go.sum>
#   build-input-images.sh modules --verify DIGEST     checks that the Harbor image DIGEST is what go.sum says: its /go.sum and /go.mod equal
#                                                     the repository's, `go mod verify` passes, its /vendor equals a fresh `go mod vendor`,
#                                                     and DIGEST is the digest this script makes of them (a hand-built image fails the last check)
#   build-input-images.sh tools [OUTDIR]              golangci-lint and govulncheck from tools/go.mod  -> osbc-gotools:tools-<12 hex>-<go version>
#   build-input-images.sh tools --verify DIGEST       checks that rebuilding gives that digest (same Go version: the builds are reproducible)
#
# The image is one uncompressed layer with fixed times, owners and modes and sorted names, so the same inputs give the same digest.
# Needs Go (the version the CI image has), and for --verify the read-only robot in HARBOR_PULL_USER and HARBOR_PULL_PASSWORD.
# This is the only place that may use the Go proxy, on the owner's machine, with every module checked against go.sum
# (and the Go checksum database).
set -eu

what=${1:-}
[ -n "$what" ] || { sed -n '4,13p' "$0" >&2; exit 2; }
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
work=$(mktemp -d)
out=${out:-$work/layout}
arch=${OSBC_ARCH:-amd64}
# A Go older than go.mod asks for the toolchain it names (GOTOOLCHAIN=go1.27.5): that download is the one step that may use the proxy,
# so it is done here once, before the builds that run with GOPROXY=off. The toolchain then comes from the module cache.
GOTOOLCHAIN=${GOTOOLCHAIN:-local}
export GOTOOLCHAIN
GOFLAGS='' GOPROXY=https://proxy.golang.org go version >&2
registry=harbor.tftsr.com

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
*) echo "usage: build-input-images.sh modules|tools [OUTDIR] | --verify DIGEST" >&2; exit 2 ;;
esac

echo "tag:    $tag"
echo "digest: $digest"
echo "layout: $out"
echo
echo "To publish (the owner, once; this script never pushes):"
echo "  skopeo copy --preserve-digests oci:$out:$tag docker://$registry/$repo:$tag"
echo "Then put the digest in packaging/$([ "$what" = modules ] && echo modules || echo tools).digest:"
echo "  image=$registry/$repo"
echo "  digest=$digest"
