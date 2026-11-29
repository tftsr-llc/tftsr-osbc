#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Prints GitHub error annotations naming the tests that failed, from the output of `go test` (the file argument).
# A job's log needs a login to read; annotations do not.
#
# Whatever the log holds, every line printed is one annotation of ours: names are cut down to a safe alphabet (no control
# characters, no '%', no ':' in a test name) and the suite lines are stripped of everything outside it, so test output
# cannot start another workflow command. No `set -e` and no pipefail on purpose: a grep that finds nothing, or a head that
# closes the pipe early, must not stop the lines after it, and a failing suite is the job's business, not this script's.
log=${1:-integration.log}
[ -f "$log" ] || exit 0

# A test name that is not made of safe characters is not printed at all (sed -n with p prints only a clean match).
grep -E -- '^[[:space:]]*--- FAIL: ' "$log" 2>/dev/null |
	sed -nE 's/^[[:space:]]*--- FAIL: ([A-Za-z0-9_/.-]+)([[:space:]].*)?$/\1/p' |
	sort -u | head -50 |
	while read -r name; do
		printf '::error title=failed test::%s\n' "$name"
	done

# The first three lines a failed test printed (the indented lines right after its "--- FAIL:" line) say why it failed. Each is cut to
# the same safe alphabet, and a test name that is not safe is skipped.
awk '
	/^[[:space:]]*--- FAIL: / { name = $0; sub(/^[[:space:]]*--- FAIL: /, "", name); sub(/[[:space:]].*$/, "", name); n = 0; next }
	/^(FAIL|ok|panic:|===|---)/ { name = ""; next }
	name != "" && /^[[:space:]]+[^[:space:]]/ && n < 3 { print name "\t" $0; n++ }
' "$log" 2>/dev/null | head -30 |
	while IFS="$(printf '\t')" read -r name line; do
		case $name in *[!A-Za-z0-9_/.-]* | "") continue ;; esac
		line=$(printf '%s' "$line" | tr -c 'A-Za-z0-9_/.-' ' ' | sed -E 's/^ +//; s/ +/ /g; s/ +$//' | cut -c1-200)
		[ -n "$line" ] && printf '::error title=detail %s::%s\n' "$name" "$line"
	done

# FAIL and panic lines say which package failed or timed out, which no test line does for a timeout or a build failure.
grep -E '^(FAIL|panic:)' "$log" 2>/dev/null |
	tr '\t' ' ' | tr -cd 'A-Za-z0-9_/.: \n-' | tr -s ':' | head -5 |
	while read -r line; do
		printf '::error title=suite::%s\n' "$line"
	done
exit 0
