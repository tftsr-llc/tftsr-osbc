#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Regenerates docs/bom/osbc-sbc-image-rpms.tsv from the SBC image (run `make sbc-image` first).
# The list is for the architecture of the image you pass (the committed file is x86_64 + noarch, from an image built from the RPM snapshot): generate one per
# release architecture (x86_64 too) before publishing.
# Usage: packaging/bom/generate.sh [image]
set -eu
image="${1:-osbc-sbc:dev}"
out="$(dirname "$0")/../../docs/bom/osbc-sbc-image-rpms.tsv"
mkdir -p "$(dirname "$out")"
# POSIX sh has no pipefail: capture first, so a failed `docker run` cannot leave a header-only file.
rpms="$(docker run --rm "$image" rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{LICENSE}\t%{VENDOR}\n')"
[ -n "$rpms" ] || { echo "no package list from $image" >&2; exit 1; }
{
	printf '# name\tversion-release\tarch\tlicense (as declared by the packager)\tvendor\n'
	printf '%s\n' "$rpms" | LC_ALL=C sort
} > "$out"
echo "wrote $out ($(wc -l < "$out") lines)"
