#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Reads `rtpengine --codecs` from standard input and fails unless the relay offers exactly the codecs OSBC is built for
# (docs/design/transcoding.md section 3): every one of them fully, and no other one at all, so no AMR and no EVS.
set -eu

want="CN G722 G729 G729a PCMA PCMU X-L16 opus red telephone-event"
listing=$(cat)
full=$(printf '%s\n' "$listing" | sed -n 's/^ *\([^: ]*\): fully supported.*/\1/p' | LC_ALL=C sort | tr '\n' ' ')
# every line that names a codec and does not say "not supported" must be one of the fully supported ones
other=$(printf '%s\n' "$listing" | grep ': ' | grep -v ': not supported' | grep -v ': fully supported' || true)
# shellcheck disable=SC2086 # one word per codec
expected=$(printf '%s\n' $want | LC_ALL=C sort | tr '\n' ' ')
[ "$full" = "$expected" ] || { echo "codecs-check: the relay fully supports [$full], want [$expected]" >&2; exit 1; }
[ -z "$other" ] || { echo "codecs-check: supported in part only: $other" >&2; exit 1; }
echo "codecs-check: the relay supports exactly: $full"
