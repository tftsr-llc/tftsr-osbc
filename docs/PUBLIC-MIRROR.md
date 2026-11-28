# Public mirror on GitHub: gates and CI plan

Target: the GitHub organisation `tftsr-llc`, "when it is safe to do so" (owner, 2026-11-28), with CI on self-hosted runners on the
project's build VM. **Nothing is pushed to GitHub until every gate below is closed.** Publishing is hard to undo: a public
repository is cloned, cached and indexed within minutes, and deleting it later does not recall copies.

## 1. Gates before the first public push

| # | Gate | Why | Status |
|---|---|---|---|
| 1 | **Rewrite the git history** (squash to a fresh initial commit, or rewrite) so no commit carries a personal or employer e-mail address; set the repository's own `user.email`. | Early commits may carry a personal or employer address; it would be public forever, and an employer address invites an ownership claim. | open (decide: fresh squashed history is simplest) |
| 2 | **Change the Go module path** from the internal Gitea host to the public path (`github.com/tftsr-llc/...`), in `go.mod` and every import. | The path exposes an internal host and an account name, and must match the mirror for `go install` to work. | done: the module is `github.com/tftsr-llc/tftsr-osbc` and no tracked file names the internal host (a release test enforces both) |
| 3 | **Secrets and private-data audit of every ref that will be public** (the mirror publishes only `main` and release tags, section 2) and of the working tree (gitleaks, trufflehog) and of the working tree: keys, tokens, license files, customer data, internal hostnames and addresses, home paths. | A public push publishes every file ever committed on the refs it carries. | open |
| 4 | **Legal review (owner's decision 2026-11-28: no outside counsel for the CLAs and trademark policy).** The CLAs, `NOTICE`, `TRADEMARKS.md` and `CONTRIBUTORS.md` are complete (owner: The Foundation for Technology Software and Reliability, LLC, an Iowa limited liability company doing business as TFTSR; Iowa law, Buchanan County venue; contact support@tftsr.com). **Still open, and not legal drafting:** the factual license questions in `THIRD_PARTY_LICENSES.md` (the `libwebsockets` license mix and the Duktape question; Kamailio's license is settled from upstream's headers, see `THIRD_PARTY_LICENSES.md`) and the AGPL network-use question for SIP callers (`docs/CODE-LICENSING.md`); the owner accepts the risk of a CLA no lawyer has read. | A wrong license statement or an unenforceable CLA is expensive to repair after outside contributions arrive. | open |
| 5 | **GPL compliance pack for images** (not needed to publish source, needed before any image is distributed): license texts in the image (**done**: `/usr/share/licenses/osbc/`), the written offer, the exact source RPMs mirrored, a per-architecture bill of materials, a build check for empty license lists. | See THIRD_PARTY_LICENSES.md. | open |
| 6 | **`OSBC_RELEASE=1 go test ./internal/hygiene` passes** (no placeholders or drafts left in the legal documents). | The legal documents must be final. | open |
| 7 | **CI for a public repository is safe** (section 3 is built and tested). | Fork pull requests run attacker-written code. | open |
| 8 | **Pricing research stays private** (it is not in this repository; the public price list is `docs/PRICING.md`). | Price floors and risks are business-confidential. | done |
| 9 | **The license server is not in this repository** and never will be. | Owner decision. | done |
| 10 | **Branch protection on `main`, with the owner as the only code owner and the only one who can approve or merge** (section 2a), the code owner's account having write access (GitHub ignores a CODEOWNERS entry for an account without it), plus: required status checks (`cla` and the CI jobs), signed commits, no force-pushes or deletions, secret scanning with push protection, Dependabot, signed tags, "require approval for all outside collaborators" for workflow runs, and a `SECURITY.md` with a reporting address. | Defaults are permissive. | open |

## 2. Who is primary after publication (decision needed)

The owner wants GitHub's CI to decide whether a pull request can be merged. That only means something if pull requests are **merged on GitHub**, so:

- **Recommended: GitHub is primary for the public project once it is published.** Pull requests, issues, reviews, CI, the required status checks, the code-owner rule and the owner's
  bypass all live there and work as described in section 2a. The private Gitea repository becomes a **pull mirror** of GitHub `main` and the release tags (a backup and the base for
  internal tooling), and nothing pushes to GitHub `main` except through GitHub pull requests. No mirror identity needs a bypass, and there are no SHA-rewriting problems.
- **Alternative: Gitea stays primary and GitHub is a one-way mirror of `main` and release tags** (fast-forward only: a squash or rebase merge on Gitea changes SHAs, so the mirror pushes
  would be rejected by linear-history and fast-forward rules unless merges there are fast-forward only). The mirror identity must then be a **deploy key or a GitHub App** (a fine-grained token acts
  as its user, and bypass actors are roles, teams, apps and deploy keys) allowed to push to the protected `main` through a ruleset bypass limited to that identity. In this mode **GitHub's checks
  gate nothing**: every change reaches GitHub `main` by the mirror, never by a GitHub pull request. The gate is then the maintainer's own procedure, which must be written down and requires a green
  GitHub `ci` run on the exact SHA before the contributor's change is pulled into Gitea. Contributors' pull requests on GitHub are never merged there; they are re-created on Gitea by the maintainer.
- In either mode, **contributor changes that touch `.github/workflows/` or `.gitea/workflows/` are never taken as they are:** the maintainer re-authors them. Pushing a fork's commits to Gitea or
  to a branch of the base repository gives them the base repository's privileges (the build-VM runner on Gitea, the base token and any secrets on GitHub), so this is forbidden unless
  every file under the workflow directories has been read, and **no repository or organisation secret may exist** on a repository that runs contributor code.

## 2a. Branch protection and code ownership (owner decision, 2026-11-28)

Applied when the repository is created on GitHub (rulesets), and the same settings on Gitea. **Two separate rulesets**, because a bypass actor skips every rule in the ruleset it is listed in,
the required status checks included:

1. *Ruleset "main: review and merge" (the owner is a bypass actor, for pull requests only):* require a pull request before merging; require review from Code Owners (only the code owner's approval counts);
   dismiss stale approvals on new commits; require conversation resolution; restrict who can push to `main` to the owner (with this restriction nobody else can merge either); linear history; no force-pushes,
   no deletion.
2. *Ruleset "main: required checks" (no bypass actors at all):* required status checks `ci` and `cla`, branch up to date with `main`, signed commits. The owner therefore **cannot** merge a pull request whose
   checks are red or missing: the bypass covers the missing second approval, not the checks.

- **The owner may bypass the code-owner approval (decided 2026-11-28),** because GitHub does not let an author approve their own pull request and a single code owner could otherwise never merge their own work.
  Nobody else may bypass. When a second maintainer exists, add them as a co-owner and remove the bypass.
- **The code owner is the GitHub account `armconsol`** (`.github/CODEOWNERS`: `* @armconsol`); the account needs write access or GitHub ignores the entry. `.gitea/CODEOWNERS` does the same on Gitea
  (a regular expression there, `.* @sarman`; Gitea only requests the review, and blocking needs the branch-protection setting).
- **Gitea repository variable `CLA_API_URL`** (Gitea settings, Actions, Variables; not in this repository): the public **https** API address of the Gitea instance (its address followed by `/api/v1`). A self-hosted runner reports its own in-cluster
  address (plain http) as `github.server_url`, and the check refuses a non-https API address because it sends a token, so without this variable the Gitea `cla` check fails closed on every run.
- **The exact required-check settings for `cla`** (a required check is matched by name, never tied to a workflow file, so a fork can add a *different* workflow that emits the same name):
  - *Gitea:* require exactly `cla / cla (pull_request_target)`, with **no wildcard** (`cla*` or `cla / *` would also match a fork's `cla / cla (pull_request)`). The event name in a status is set by the
    server and a `pull_request_target` workflow is only ever read from the base branch. Note that Gitea asks for approval of fork runs only until a contributor has one merged pull request.
  - *GitHub:* the required check is the job name `cla`; pinning the source to the GitHub Actions app does not help (a fork workflow is the same app). So: "require approval for all outside collaborators"
    with every workflow file in the diff read before approving, the code-owner rule on `.github/workflows/` and `.gitea/workflows/`, and, where the plan allows, a ruleset "require workflows to pass"
    pinned to `.github/workflows/cla.yml` on `refs/heads/main`. Do not add `branches:` or `paths:` filters to the `cla` workflows (Gitea reports a filtered-out required workflow as a passing "skipped" check).
  The CLA-check workflow itself is added by the CLA-check change.

## 3. CI: GitHub-hosted runners now, an isolated self-hosted runner only when it is ready

**Decision (owner, 2026-11-28): all GitHub CI runs on GitHub-hosted runners until the isolated runner below is fully built and tested,** so no contributor code touches the project's own machines. The workflows
(`.github/workflows/ci.yml` and `cla.yml`) say `runs-on: ubuntu-24.04` or `ubuntu-latest`, and a hygiene test fails if any workflow mentions a self-hosted runner, uses an action that is not pinned to a full commit id,
or loses its read-only token. `ci` has two jobs, `go` (tests and lint) and `integration` (builds the SBC image and runs the real-stack suite); the import gate requires **the whole `ci` workflow run to succeed** on the pull
request's exact head commit. Moving to a self-hosted runner later is a separate, deliberate change.

**What actually keeps fork code off the project's machines** is not the guard test (a fork pull request runs its own copy of the workflow files and of the test): it is that **no self-hosted runner is registered to the
`tftsr-llc` organisation or to the repository**. With none, a job that asks for one only waits in the queue and never runs. Also set Actions, "Require approval for all external contributors" (the name of the setting changes: verify), and,
if a runner group is ever created, exclude public repositories from it.

**What the import tool must verify on GitHub** (a green `ci` is not enough by itself, because a fork can edit `ci.yml` or the `Makefile` to `true` and still get a green run):
- Find the run with `GET /repos/<org>/<repo>/actions/workflows/ci.yml/runs?event=pull_request&head_sha=<head>`. Match on the workflow's **path** (`.github/workflows/ci.yml`) and workflow id, never on the name `ci` (a fork can add another workflow with that name).
- The run is `completed` and `success`, its `head_sha` equals the commit the tool will import, its head repository equals the pull request's, and a newer attempt wins. `action_required` (awaiting approval) is a failure. Do not rely on `pull_requests[]`: it is empty for forks.
- Read the **jobs** (`GET /actions/runs/<id>/jobs`): exactly the expected jobs, `go` and `integration`, each `success` and not skipped (a run whose jobs are all skipped reports success).
- **Refuse, or send for manual review, any pull request that touches what makes the checks meaningful:** `.github/**`, `.gitea/**`, `Makefile`, `.golangci.yml`, `internal/hygiene/**`, `go.mod`, `packaging/**`. Compute this on the owner's side from a git diff against the merge base (the files API stops at 3000 files). Test code can still be weakened (a skipped test); only the owner's review of the diff catches that.
- GitHub tested the pull request merged onto `main` at that moment (`refs/pull/N/merge`), so require that `main` has not moved since (or re-run), and import exactly the verified commit, never the moving pull request reference.

GitHub's guidance is not to use self-hosted runners for public repositories unless they are ephemeral and isolated, and the build VM sits on the internal network next to a runner that serves other projects. The rest of
this section is therefore a set of **conditions that must hold before any fork pull request may reach a self-hosted runner**.

1. **A discarded VM per job, with no route to the internal network.** Fork code must run in a per-job VM or microVM that is destroyed afterwards (a rootless container on the shared build VM is not enough:
   an escape would land next to the internal Gitea runner). Network rules live **upstream of the VM** (a separate VLAN with edge-firewall rules, not rules on the VM itself, which anyone with root there can
   remove): outbound only to what the tests need. Allowing "GitHub" is not containment (gists, raw content and releases allow exfiltration and command and control): the residual risk is real and is stated, not solved.
2. **Hard limits outside the workflow file:** wall-clock, CPU, memory, disk and process limits are enforced by the VM or runner side (`timeout-minutes` lives in a file the pull request can edit).
3. **Fork pull requests run only after a human approves them** ("require approval for all outside collaborators"; verify the exact wording of the setting in the organisation, as it changes). The approver
   reads the whole diff including every workflow file and checks that the run's head SHA is the SHA that was read; each new push needs a new approval. Pull requests from branches of the repository come
   from accounts with write access (the owner alone, at first).
4. **No secrets anywhere near it:** no repository or organisation secrets, a read-only `GITHUB_TOKEN`, no long-lived credentials on the runner or in its registration files. Minting just-in-time runner
   registrations needs a credential (a GitHub App key or an administrative token): it lives **outside every job sandbox** (on the host that creates the VMs), scoped to runner registration only, and is rotated.
5. **Nothing persists between jobs:** no shared module or build cache, no container image or layer store, no artifacts consumed by a later privileged workflow (`workflow_run` must not use a fork's artifacts).
6. **Runner group:** restricted to this repository, and only if the organisation's plan supports it (custom runner groups and "selected workflows" restrictions depend on the plan: verify; a restriction pinned to
   `refs/heads/main` would also keep every pull request off the runner, so it is not used for PR checks). GitHub has no setting to refuse fork events at the runner group: item 3 is that control.
7. **Docker policy for the integration suite:** the tests build and run images, so each job VM has its own container engine that is destroyed with it; no host socket is ever mounted. The `--privileged` systemd test
   (`TestTheHardenedServiceRunsUnderSystemd`) runs inside that throw-away VM or is skipped; a skip is shown in the job summary, and a release is not cut from a run where it skipped.
8. **No `pull_request_target` with a checkout of a pull request.** The CLA check uses `pull_request_target` because it checks out nothing from the pull request.
9. **Deployment as code** in the infrastructure repository (new role and playbook), applied with `--check --diff`, with a rollback section in its runbook.

## 4. Open decisions for the owner

- **Primary after publication:** GitHub primary with Gitea as a pull mirror (recommended, section 2), or Gitea primary with a one-way mirror in which GitHub's checks gate nothing.
- Fresh squashed history (recommended) or a rewritten history (gate 1).
- The exact legal name and entity type (gate 4).
- Whether fork pull requests may use the self-hosted runner at all before the section 3 conditions are met (recommended: no, GitHub-hosted runners until then).
