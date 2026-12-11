#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Fails when a pull request says that a tool wrote it: the commit messages of the range, the title (PR_TITLE) or the description (PR_BODY)
# mention an AI assistant or carry an attribution trailer. The owner's rule is that nothing in the history or the pull requests cites one.
#
#   scripts/check-no-ai-cites.sh BASE..HEAD        (PR_TITLE and PR_BODY in the environment, both optional)
#
# It prints where it found a match (the commit, the title or the description), never the text itself. A change that has to talk about one of
# these words (the import policy for contributor files, say) words it some other way in the commit message; the files are not checked.
set -eu

range=${1:-}
[ -n "$range" ] || { echo "usage: $0 BASE..HEAD" >&2; exit 2; }

# The words an attribution uses, and the robot emoji, matched as bytes so the locale does not matter.
robot=$(printf '\360\237\244\226')
# "generated with" alone is ordinary wording (mocks generated with mockgen), so only its AI forms count. Runs of spaces and dashes are tolerated.
pattern="claude|anthropic|co-?(authored|developed)[- [:space:]]*by|generated[[:space:]]+(with|by)[[:space:]]+(an?[[:space:]]+)?(ai|llm|chatgpt|copilot)|ai-generated|ai[- [:space:]]+assisted|:robot|$robot"

found=0
hit() { printf '%s\n' "$1" | LC_ALL=C grep -i -q -E -e "$pattern"; }

if [ -n "${PR_TITLE:-}" ] && hit "$PR_TITLE"; then
	echo "the pull request title mentions an AI assistant"
	found=1
fi
if [ -n "${PR_BODY:-}" ] && hit "$PR_BODY"; then
	echo "the pull request description mentions an AI assistant or carries an attribution line"
	found=1
fi

# --end-of-options: the range is a revision range, never an option (--all would list every commit of the repository).
commits=$(git rev-list --end-of-options "$range") || { echo "cannot list $range" >&2; exit 2; }
for c in $commits; do
	if git log -n 1 --format='%an%n%ae%n%cn%n%ce%n%B' "$c" | LC_ALL=C grep -i -q -E -e "$pattern"; then
		echo "commit $(git rev-parse --short "$c") mentions an AI assistant (message, author or committer) or carries an attribution trailer"
		found=1
	fi
done

if [ "$found" -ne 0 ]; then
	echo "Remove those lines (git commit --amend, or rebase and reword, then force-push your own branch; edit the pull request text)." >&2
	exit 1
fi
