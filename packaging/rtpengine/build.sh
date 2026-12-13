#!/bin/sh
# Build the RTPEngine RPM in a container and copy it to ./out/. (The build context is packaging/: the snapshot installer and the keys live there.)
# Usage: ./build.sh [extra docker build args, e.g. --platform linux/amd64]
set -eu

here=$(cd "$(dirname "$0")" && pwd)
out="${here}/out"

mkdir -p "${out}"
# an RPM of an earlier release left here would make the image build find two
rm -f "${out}"/*.rpm
docker build \
    --file "${here}/Containerfile" \
    --target export \
    --output "type=local,dest=${out}" \
    "$@" \
    "${here}/.."

echo "RPMs written to ${out}:"
ls -1 "${out}"
