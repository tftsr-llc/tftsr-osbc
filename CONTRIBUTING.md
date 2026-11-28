# Contributing to OSBC

OSBC is free software under the GNU AGPL-3.0-only (see LICENSE and NOTICE).

## Where to send a pull request

**The preferred place for pull requests is the project's own Gitea server: https://gogs.tftsr.com/sarman/tftsr-osbc**. Self-registration is disabled there: **to get an account, write to support@tftsr.com**. A pull request opened there is reviewed by the maintainer directly, and the CI checks run on the project's own infrastructure.

The project is also on GitHub, at https://github.com/tftsr-llc/tftsr-osbc. That repository is a **mirror** of the primary one (its `main` branch and release
tags are published from the primary), and it accepts pull requests too, for people who would rather not create another account. Those are not merged on
GitHub: after the same checks pass there (the CLA and a build and test run), the change is reviewed by the maintainer and **imported** into the primary repository,
which takes a little longer, and the GitHub pull request is then closed with a comment saying it was accepted and merged. Whichever you choose, the rules below are the same.

## Before your first pull request

**Outside contributions are not being accepted yet.** The CLA and the trademark policy are final (version 1.0), but the public repository is not open yet (tracked in `docs/ROADMAP.md`); this page describes the process that starts then.

1. Read the **Contributor License Agreement** (CLA.md for individuals, CLA-CORPORATE.md if you contribute on behalf of an
   organisation) and accept it by writing this sentence on a line of its own in a comment on your first pull request (or in its
   description): `I have read the CLA (individual, version 1.0) and I agree.` The CI check "cla" looks for exactly
   that, written by the pull request's author. Organisations: see CLA-CORPORATE.md. The CLA keeps your copyright with you and lets the project also offer a commercial license.
2. A maintainer adds your name to [CONTRIBUTORS.md](CONTRIBUTORS.md) when your first pull request is merged, if you want to be listed.
3. Sign off every commit (`git commit -s`): it adds a `Signed-off-by:` line, with the e-mail address of the commit's
   author, stating you wrote the change or have the right to submit it (the Developer Certificate of Origin,
   https://developercertificate.org). The CI check fails a commit without it; fix with `git commit --amend -s` or
   `git rebase --signoff main`.
4. The CI check "cla" runs on `pull_request_target`: its workflow comes from the pull request's base branch and its code and lists from the default branch, never
   from your pull request, so the change it judges cannot alter it. (The accounts listed as exempt skip both the CLA and the sign-off check.) After you write the CLA sentence in a comment, edit the pull request
   description (any edit) or push again to re-run it: a comment alone does not re-run the check.

## How we work

- Test first: write the failing test, make it pass, run `make test lint`. Integration tests (`make integration`) run
  the real Kamailio and RTPEngine in the image and take about 25 minutes.
- Security-sensitive code (anything that handles packets, licenses or configuration) gets a security review before it
  is merged.
- Keep `README.md` and `docs/` accurate in the same pull request.
- Every Go source file starts with `// SPDX-License-Identifier: AGPL-3.0-only` (a test checks this); scripts and build files
  we add carry the same identifier in a comment.
- New dependencies must be under Apache-2.0, MIT, BSD-2/3-Clause or ISC (copyleft code cannot be accepted: it would
  prevent the commercial license in CLA section 3) unless the Project Owner agreed otherwise in writing first, and must
  be added to THIRD_PARTY_LICENSES.md.
- Never commit secrets, keys, license files or customer data. The license server is a separate private repository.
