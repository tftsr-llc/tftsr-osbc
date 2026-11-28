#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Mirrors the primary repository's main branch and its release tags (v*) to the public GitHub repository. This is the ONLY thing that
# updates GitHub: the GitHub rulesets allow nobody else to create, update or delete a branch or a v* tag.
#
#   scripts/mirror-to-github.sh [--dry-run | --check-key]
#
# Run it from a clone of the primary repository after merging, with the deploy key registered on the GitHub repository.
# It pushes fixed refs only, as plain fast-forwards: no force, no mirror, no all-tags, no deletions, so work branches, other tags and
# imported contributor branches can never reach GitHub, and a GitHub that has moved on its own makes the push fail instead of being overwritten.
#
# Refuses (and pushes nothing) unless:
#   - the local main is exactly the primary's main (after fetching it),
#   - every v* tag is on main (and is signed, unless MIRROR_REQUIRE_SIGNED_TAGS=0),
#   - gitleaks finds nothing in the history of main (unless MIRROR_SKIP_GITLEAKS=1, for tests only),
#   - GitHub says the key is THIS repository's deploy key. ssh is run with no configuration file and no agent, so it can offer that key and
#     nothing else: an ssh configuration or agent that supplied the owner's own key would push as the owner (the rulesets would refuse it,
#     but the script must not even try). --check-key does only this check.
#
# Environment (all optional):
#   MIRROR_REMOTE               the GitHub clone URL            (default git@github.com:tftsr-llc/tftsr-osbc.git)
#   MIRROR_SSH_KEY              the deploy key's private half   (default ~/.ssh/osbc-mirror)
#   MIRROR_SSH                  the ssh program                 (default ssh; tests replace it)
#   MIRROR_PRIMARY              the primary's remote name       (default origin)
#   MIRROR_REQUIRE_SIGNED_TAGS  1 (default) or 0
#   MIRROR_SKIP_GITLEAKS        0 (default) or 1

set -eu

REMOTE=${MIRROR_REMOTE:-git@github.com:tftsr-llc/tftsr-osbc.git}
KEY=${MIRROR_SSH_KEY:-${HOME:-/nonexistent}/.ssh/osbc-mirror}
PRIMARY=${MIRROR_PRIMARY:-origin}
SIGNED=${MIRROR_REQUIRE_SIGNED_TAGS:-1}
SKIP_LEAKS=${MIRROR_SKIP_GITLEAKS:-0}
SSH_BIN=${MIRROR_SSH:-ssh}

dry=""
check_only=0
case "${1:-}" in
  "") ;;
  --dry-run) dry="--dry-run" ;;
  --check-key) check_only=1 ;;
  *) echo "usage: $0 [--dry-run | --check-key]" >&2; exit 2 ;;
esac

fail() { echo "mirror-to-github: $*" >&2; exit 1; }

# ssh, without the owner's configuration (-F /dev/null) and without the agent, offering only the deploy key.
ssh_opts="-F /dev/null -o IdentityAgent=none -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -i $KEY"

# GitHub greets a deploy key with the repository's name ("Hi owner/repo!") and a user's key with the user's name.
check_key() {
  case "$REMOTE" in
    /* | file://*) return 0 ;; # a local path: no ssh (tests)
  esac
  [ -r "$KEY" ] || fail "the deploy key $KEY is not readable"
  userhost=${REMOTE%%:*}
  slug=${REMOTE#*:}
  slug=${slug%.git}
  # shellcheck disable=SC2086 # $ssh_opts is a list of options, one word each, built above
  greeting=$("$SSH_BIN" $ssh_opts -T "$userhost" 2>&1 || true)
  case "$greeting" in
    "Hi $slug! "*) ;;
    *) fail "the key $KEY is not the deploy key of $slug (GitHub says: $(printf '%s' "$greeting" | head -c 120)): refusing to push as anyone else" ;;
  esac
}

if [ "$check_only" = "1" ]; then
  check_key
  slug=${REMOTE#*:}
  echo "the key is the deploy key of ${slug%.git}"
  exit 0
fi

git rev-parse --git-dir >/dev/null 2>&1 || fail "run it from a clone of the primary repository"

# 1. what is merged in the primary is what gets mirrored
git fetch --quiet --no-tags "$PRIMARY" main || fail "cannot fetch main from the primary ($PRIMARY)"
local_main=$(git rev-parse --verify refs/heads/main) || fail "there is no local main"
primary_main=$(git rev-parse --verify "refs/remotes/$PRIMARY/main") || fail "the primary has no main"
[ "$local_main" = "$primary_main" ] || fail "local main ($local_main) is not the primary's main ($primary_main): merge, fetch and fast-forward first"

# 2. release tags: v* only, on main, signed
tags=""
for t in $(git tag --list 'v*'); do
  git merge-base --is-ancestor "$(git rev-parse "$t^{commit}")" "$local_main" || fail "tag $t is not on main"
  if [ "$SIGNED" = "1" ]; then
    git verify-tag "$t" >/dev/null 2>&1 || fail "tag $t is not signed with a key this machine trusts"
  fi
  tags="$tags refs/tags/$t:refs/tags/$t"
done

# 3. nothing that looks like a secret may become public
if [ "$SKIP_LEAKS" != "1" ]; then
  command -v gitleaks >/dev/null 2>&1 || fail "gitleaks is not installed (brew install gitleaks): refusing to publish unscanned history"
  gitleaks git --log-opts="refs/heads/main" --redact --no-banner . >/dev/null 2>&1 || fail "gitleaks reports findings in the history of main: look at them (gitleaks git --redact --log-opts=main .)"
fi

# 4. the push: fixed refs, plain fast-forwards, the deploy key only
case "$REMOTE" in
  /* | file://*) ssh_cmd="" ;;
  *) check_key
     ssh_cmd="$SSH_BIN $ssh_opts" ;;
esac

echo "mirroring main ($local_main) and the tags:${tags:- (none)} to $REMOTE ${dry:+(dry run)}"
if [ -n "$ssh_cmd" ]; then GIT_SSH_COMMAND=$ssh_cmd; export GIT_SSH_COMMAND; fi
# shellcheck disable=SC2086 # $dry is empty or one option, and $tags a list of refspecs made above from validated tag names, one word each
git -c core.hooksPath=/dev/null push $dry --porcelain "$REMOTE" refs/heads/main:refs/heads/main $tags
echo "done"
