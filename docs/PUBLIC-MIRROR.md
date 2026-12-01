# Public mirror on GitHub: gates and CI plan

Target: the GitHub organisation `tftsr-llc`, "when it is safe to do so" (owner, 2026-11-28), with CI on self-hosted runners on the
project's build VM. **Nothing is pushed to GitHub until every gate below is closed.** Publishing is hard to undo: a public
repository is cloned, cached and indexed within minutes, and deleting it later does not recall copies.

## 1. Gates before the first public push

| # | Gate | Why | Status |
|---|---|---|---|
| 1 | **Rewrite the git history** (squash to a fresh initial commit, or rewrite) so no commit carries a personal or employer e-mail address; set the repository's own `user.email`. | Early commits may carry a personal or employer address; it would be public forever, and an employer address invites an ownership claim. | done (2026-11-28): `main` was rewritten in place once (the root commit's author and the name variant); 19 commits, tree unchanged, a backup bundle kept |
| 2 | **Change the Go module path** from the internal Gitea host to the public path (`github.com/tftsr-llc/...`), in `go.mod` and every import. | The path exposes an internal host and an account name, and must match the mirror for `go install` to work. | done: the module is `github.com/tftsr-llc/tftsr-osbc` and no tracked file names the internal host (a release test enforces both) |
| 3 | **Secrets and private-data audit of every ref that will be public** (the mirror publishes only `main` and release tags, section 2) and of the working tree (gitleaks, trufflehog) and of the working tree: keys, tokens, license files, customer data, internal hostnames and addresses, home paths. | A public push publishes every file ever committed on the refs it carries. | done (2026-11-28): gitleaks over every commit of `main`: no findings; the mirror script scans again before every push |
| 4 | **Legal review (owner's decision 2026-11-28: no outside counsel for the CLAs and trademark policy).** The CLAs, `NOTICE`, `TRADEMARKS.md` and `CONTRIBUTORS.md` are complete (owner: The Foundation for Technology Software and Reliability, LLC, an Iowa limited liability company doing business as TFTSR; Iowa law, Buchanan County venue; contact support@tftsr.com). **Still open, and not legal drafting:** the factual license questions in `THIRD_PARTY_LICENSES.md` (the `libwebsockets` license mix and the Duktape question; Kamailio's license is settled from upstream's headers, see `THIRD_PARTY_LICENSES.md`) and the AGPL network-use question for SIP callers (`docs/CODE-LICENSING.md`); the owner accepts the risk of a CLA no lawyer has read. | A wrong license statement or an unenforceable CLA is expensive to repair after outside contributions arrive. | owner's decision: no outside counsel; the texts are final (version 1.0) |
| 5 | **GPL compliance pack for images** (not needed to publish source, needed before any image is distributed): license texts in the image (**done**: `/usr/share/licenses/osbc/`), the written offer, the exact source RPMs mirrored, a per-architecture bill of materials, a build check for empty license lists. | See THIRD_PARTY_LICENSES.md. | open, but only before an image is distributed (the licence texts of the components are in the image already; the written offer, the source RPMs and an x86_64 bill of materials are still to do) |
| 6 | **`OSBC_RELEASE=1 go test ./internal/hygiene` passes** (no placeholders or drafts left in the legal documents). | The legal documents must be final. | done (2026-11-28): `OSBC_RELEASE=1 go test ./internal/hygiene` passes since the opening change |
| 7 | **CI for a public repository is safe** (section 3 is built and tested). | Fork pull requests run attacker-written code. | done (2026-11-28): the first two GitHub `ci` runs; the second, on `f363267`, passed both jobs (`go` and `integration`) |
| 8 | **Pricing stays private**: neither the research nor the price list is in this repository, and no price figure is in any document (`internal/hygiene` fails on a price list or a dollar amount in the tree). | Price floors, prices and risks are business-confidential. | done |
| 9 | **The price list is in the published history** (found 2026-12-01). `docs/PRICING.md` was added by commit be5c8af (#13) and was pushed to the public repository on 2026-11-28 with the first push; the roadmap quoted some of its figures; `docs/LICENSE-V2.md` carried a percentage. They were removed from the tree on 2026-12-01 (and `internal/hygiene` now fails on a price list, a price figure or a link to one), but **every earlier commit still has them**, on GitHub and on the primary, in `refs/pull/*` of the primary, in the backups and in every clone. The figures are to be treated as disclosed. What is to be done (the owner decides, the plan is not carried out by the assistant): (1) mirror the removal at once, so that the tip stops serving the file; (2) rewrite the history for good (`git filter-repo --path docs/PRICING.md --invert-paths`, and `--replace-text` for the figures in `docs/ROADMAP.md` and `docs/LICENSE-V2.md`, with the replacement file kept outside the repository), on the primary too (force-push `main`, delete or rebase the old branches, drop the pull-request refs, re-clone everywhere); (3) publish it: either **delete and recreate the GitHub repository** (it has no forks, pull requests, issues, tags or releases yet; then rebuild the rulesets, settings, deploy key and CODEOWNERS of section 2a) or force-push once with a temporary ruleset bypass and ask GitHub Support to purge cached views and unreachable commits (old commit ids stay fetchable by id until GitHub collects them); (4) search the result before it goes out (`git rev-list --all --objects | grep -i pric`, `git log --all -G` for the figures, over a `git clone --mirror` so that `refs/pull/*` is covered, and a gitleaks rule file that names the figures, kept outside the repository, passed to the mirror script's gitleaks step). | A removed file is still in every earlier commit and in every clone made of them. | **open** |
| 10 | **The license server is not in this repository** and never will be. | Owner decision. | done |
| 11 | **Branch protection on `main`, with the owner as the only code owner and the only one who can approve or merge** (section 2a), the code owner's account having write access (GitHub ignores a CODEOWNERS entry for an account without it), plus: required status checks (`cla` and the CI jobs), signed commits, no force-pushes or deletions, secret scanning with push protection, Dependabot, signed tags, "require approval for all outside collaborators" for workflow runs, and a `SECURITY.md` with a reporting address. | Defaults are permissive. | done on both sides (2026-11-28): Gitea branch protection; on GitHub two rulesets, the settings of section 2a, and the deploy key |

## 2. Gitea is primary; GitHub is a one-way mirror (owner decision, 2026-11-28)

The private Gitea repository is where the project is developed, reviewed and merged. GitHub carries a **read-only copy of `main` and the release tags**, the pull requests and issues of outside contributors, and the CI that proves a
contribution before it is imported.

- **The mirror** is `scripts/mirror-to-github.sh`, run by the owner from a clone after a merge. It pushes **fixed refs as plain fast-forwards** (`main`, and tags `v*` that are on `main` and signed), with the deploy key `osbc-mirror`: never a force,
  `--mirror`, `--tags` or a deletion, so work branches, other tags and imported contributor branches cannot reach GitHub, and a GitHub that has moved on its own makes the push fail. It refuses unless the local `main` equals the primary's, and
  unless gitleaks finds nothing in the history. Gitea's built-in push mirror is not used (it may push every branch and tag). Merges on Gitea stay fast-forward-compatible: a change must never be rewritten after it was mirrored.
- **GitHub pull requests are never merged on GitHub.** The rulesets allow no push to any branch or `v*` tag except by the deploy key; closing a pull request stays possible.
- **Contribution flow:** a contributor opens a pull request on GitHub; the `cla` and `ci` workflows run (for a fork, `ci` only after the owner approved the run); `gh-import verify` decides (section 5); `gh-import import` puts the verified commit in the
  **staging repository** and opens a pull request there (section 6); the owner reviews and approves it; `accept` (to be built) fast-forwards the exact commit into the primary's `main` and closes the GitHub pull request with a comment saying it was
  accepted and merged (or `reject` closes it with a short explanation); the mirror then publishes it. Contributors, their CLA acceptances and the ledger are recorded on every merge.
- **Issues:** an open GitHub issue is imported only when the owner labels it, as inert text, never with an internal URL (to be built).
- **Workflow files are never imported as they are** (section 5): a change to them is re-authored by the owner.

## 2a. What is configured where (done 2026-11-28)

**Gitea (binding), repository `tftsr-osbc`:** branch protection on `main`: pushes and merges only by the owner; required status checks with **exact names** `ci / go (pull_request)` and `cla / cla (pull_request_target)`; no force-push; the owner cannot override
a red or missing check (`block_admin_merge_override`); no required approvals (Gitea does not let an author approve their own pull request: the checks are the gate); signed commits are not required (a contributor's commits cannot be re-signed without changing
their ids). The repository variable `CLA_API_URL` (the public https API address; a self-hosted runner reports its own plain-http address, which the check refuses) must stay set. `.gitea/CODEOWNERS` is a regular expression, `.* @sarman`. **Accounts:** self-registration is disabled on this Gitea; people who want to send a pull request there ask for an account at support@tftsr.com.
**Runners:** the CI jobs (`ci`, `cla`) run on the cluster's global `ubuntu-latest` runners. The build VM's runner `tftsr-build-01-osbc` (label `tftsr-osbc`, meant for the real-stack suite) is registered at **user level**, so recreating a repository
can never strand it again; no workflow asks for its label yet. **The repository was recreated on 2026-11-28** (section 8).

**Gitea, repository `tftsr-osbc-import` (staging):** private, **Actions off**, no secrets, no mirror, wiki, projects, packages and releases off. The restricted user `osbc-import` is its only collaborator (write); its token (scope `write:repository`, Vault path
`tftsr/osbc/import-gitea`) cannot see the primary repository, use the admin API or create repositories.

**GitHub, `tftsr-llc/tftsr-osbc` (public), organisation `tftsr-llc` (Free plan; two-factor authentication required):**
- **Rulesets:** `branches: mirror only` (all branches) and `tags: mirror only` (`v*`): creation, update, deletion and force-pushes are restricted; the only bypass is the deploy key `osbc-mirror` (write). The owner is not a bypass actor. There is deliberately **no
  required-checks rule on GitHub `main`**: it would reject the owner's own commits, which never ran GitHub checks.
- **Settings:** secret scanning with push protection, Dependabot alerts and security updates, private vulnerability reporting, the workflow token read-only and Actions may not approve pull requests, **approval for all external contributors**, only
  GitHub-owned actions may run, wiki and projects off, **no self-hosted runner**.
- **Code owner:** `.github/CODEOWNERS` is `* @armconsol` (an organisation owner, so the entry takes effect).
- **What the Free plan does not give:** the ruleset rule "require workflows to pass" (Enterprise). A required check is matched by name, so a fork could add a different workflow that emits the same name; the import tool's checks (app, workflow path, event,
  branch and commit, section 5) are the defence, not the name. `cla` runs on `pull_request_target` (base-branch code only, no approval needed); do not add `branches:` or `paths:` filters to it (Gitea reports a filtered-out required workflow as a passing "skipped").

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
- Read the **jobs** (`GET /actions/runs/<id>/jobs`): exactly the expected jobs, `go` and `integration`, each `success` and not skipped (a run whose jobs are all skipped reports success), with no duplicated names. The run must be this pull request's own: same fork, same **branch** and commit, event `pull_request`, and **no other pull request (any state, any base) may use the same branch**.
- **Deny by default.** A change is imported as it is only when **every changed path, in every commit and in the net diff** (a file one commit adds and a later one removes would otherwise be hidden), is under product code or documentation and passes all of: it is under `cmd/`, `internal/`, `docs/`, `test/` or is `README.md` (matched **exactly**, case-sensitively, and every directory name is lower case); it is a plain non-executable file (mode 100644: no symlink, submodule or executable); it has an allowed kind (`.go .md .txt .json .cfg .golden` under the code areas, `.md .txt .png .jpg .svg .drawio` under `docs/`, anything but code under `testdata/`; **never** `.syso .c .h .s`, scripts or binaries, which the Go tool links or runs); it does not differ from an existing path only in case (the owner's macOS file system would merge them); it is not under the areas the owner re-authors (`cmd/cla-check/`, `cmd/gh-import/`, `internal/hygiene/`, `internal/clacheck/`, `internal/ghimport/`, `internal/license/`, `docs/bom/`, and the policy, legal and pricing documents `docs/LICENSING.md`, `CODE-LICENSING.md`, `LICENSE-V2.md`, `PRICING.md`, `BRANDING.md`, `PUBLIC-MIRROR.md`, `FLEET-MANAGEMENT.md`, `ROADMAP.md`); and it is not a file named Makefile, GNUmakefile, makefile, go.mod, go.sum, go.work, go.work.sum, CODEOWNERS, Dockerfile, Containerfile, LICENSE, NOTICE, CLAUDE.md or AGENTS.md anywhere. Anything else is refused: workflows, `packaging/`, `cla/`, `vendor/`, new root files, any path with a dot-component (`.github`, `.claude`, `.vscode`, `.gitattributes`, `.dockerignore` ...), and paths with control, space or non-ASCII characters. The diff is computed on the owner's side from git, with renames listed as both paths and `diff.relative` ignored.
- **Allowed Go code still runs.** Every imported `.go` file can execute code when anyone runs `go test`, `make` or the linter on it (`init` functions, `TestMain`, cgo), and a green GitHub run says nothing about that. **Do not run any of them on a pull request's commit until you have read every Go file in it**; the report lists all Go files and fixtures for exactly that, and prints a warning. After the import they run on the internal runner too, which is why the staging repository has no runner and imports are read before they are merged.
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

- Whether fork pull requests may ever use a self-hosted runner (recommended: no; GitHub-hosted until the section 3 conditions are met and tested).
- Whether the import tool mirrors Gitea issue state back to GitHub issues (recommended: a closing comment only).
- The GitHub `cla` run lookup stays off until a real fork pull request shows how GitHub reports `pull_request_target` runs (section 5).

## 5. The verdict is a contract

`gh-import verify` prints, and pins under `refs/gh-import/<N>/<commit>`, the exact head it verified, together with `main` (identical on GitHub and in the primary repository), the `ci` run, the commits and the changed files.
The import step must take **that commit and no other**, must refuse unless the primary's `main` still equals the verified one, and must push fast-forward only with an expected old value. The pull request is read again at the end of
the check, so a push or a close in between voids the verdict. The CLA version and the signatory ledger are read from the primary repository's `main` **commit**, never from the working tree, and only the project's own repository
is accepted (a typo-squatted one could answer every question as an attacker likes). Imports take **only the pull request author's own commits**: a commit whose author address belongs to someone else, a ledger member included,
is credited to them by GitHub whatever they consented to, so a second author opens their own pull request. The GitHub `cla` run is an extra signal and **off by default**: for `pull_request_target` GitHub reports the base commit,
and no pull request list for forks, so a run cannot be tied to the pull request with certainty (to be confirmed on the first real fork pull request); the owner-side re-check of the CLA rules is the authority.

## 6. The import step (`gh-import import`)

`gh-import import -repo <public repo> -pr N -sha <the head verify printed> -gitea-url https://<gitea>` verifies the pull request again and refuses unless the verified head equals the `-sha` the owner confirmed. Everything that can refuse
happens **before the first write**:

- the gate (section 5), and the confirmed `-sha`;
- **the target:** the staging repository must be a repository of its own, different from the primary one (its name is compared with the primary remote's), the Gitea address must be **on the primary remote's host** (a mistyped or look-alike host
  would receive the token with the first request), and the staging repository must pass a check made with the token itself: it is the configured one, **private, with Actions off, and the token cannot administer it**;
- the staging repository's `main` must be an ancestor of the primary's (never forced), and the lookups of the branch and of an existing pull request must succeed.

Then it:

1. fast-forwards the staging repository's `main` to the primary's `main`;
2. pushes the pinned verified commit (`refs/gh-import/N/<commit>`) to the branch `gh-pr-N` of the staging repository, replacing an older import of the same pull request only **under a lease** on the value it last saw. The pusher accepts only two
   push shapes, and refuses a `+` in a refspec itself (git would treat it as an unconditional force that overrides the lease);
3. opens, or updates, the pull request in the staging repository (only this repository's own `gh-pr-N` branch into `main` counts as the existing one: a fork's pull request using the name does not). What the contributor wrote (their login and
   the title, on one line) appears **only inside a code fence** longer than any backtick run in it, stripped of control, invisible and reordering Unicode characters; the title is reduced to letters, digits and a few quiet symbols; the changed files
   are listed (all Go files and fixtures first: they run when anyone runs go test, make or the linter, and on the internal runner after the import); the link to the GitHub pull request is **built from the repository and the number**,
   never taken from GitHub's answer; a new signatory is shown as the ledger line to record.

It uses the **staging bot** (`osbc-import`): a restricted Gitea user, a collaborator with write access only on the staging repository, with a token of scope `write:repository` kept in Vault at `tftsr/osbc/import-gitea` and read from
**`GH_IMPORT_STAGING_TOKEN`** (a name specific to this tool: a generic `GITEA_TOKEN` is often the owner's own, far more powerful token, and is ignored) or from Vault. It cannot see the primary repository, use the admin API or create repositories.
The token travels in an HTTP header only (never argv, a URL or `.git/config`), scoped to the staging URL; git is run **without the owner's global configuration** (an `insteadOf` rewrite could send the push to another host; a credential helper could store
or erase the owner's own credentials) and **without following redirects**; the API client never follows redirects either; a failed read (never a write) is retried a few times. Errors never carry the token.

**Re-running is safe.** If the branch was pushed but the pull request could not be written, run the same command again: the push is a no-op under its lease and the pull request is then created (or updated, if one is open).
Merging into the primary repository (`accept`) is a separate step with the owner's own login.

## 7. The first push (done 2026-11-28) and every push after it

**What happened.** The repository was opened with the pull request that replaced the "not accepting contributions yet" paragraph, and `main` was mirrored with `scripts/mirror-to-github.sh` from a fresh clone, on the machine that holds the deploy key.
Two things were learned and are fixed in the script and the tests: ssh offered the owner's own key from the agent and the ssh configuration (GitHub then saw the owner, and the rulesets refused the push: the script now runs ssh with no configuration and no agent, and refuses
unless GitHub greets the key as this repository's deploy key), and seven integration tests failed on GitHub's Linux runner because a scratch directory mounted into a capability-less container was `0700` (the fixture directory is now `0755`, with a test).

**After any merge on Gitea,** to publish it:

1. From a fresh clone of the primary on the machine that holds the deploy key: `git clone <primary> /tmp/osbc-mirror && cd /tmp/osbc-mirror`, with `gitleaks` on the `PATH`.
2. `scripts/mirror-to-github.sh --check-key` (is the key the repository's deploy key?), then `scripts/mirror-to-github.sh --dry-run`, then `scripts/mirror-to-github.sh`. It pushes `main` (and signed `v*` tags on `main`) as plain fast-forwards. It never forces.
3. Watch the GitHub `ci` run (Actions tab). The `integration` job takes about 28 minutes. A change to the workflow or the tests is made in the primary, merged there and mirrored again, never edited on GitHub (the rulesets would refuse it).

**Still to be seen with a real pull request:** `gh-import verify` / `import` / `accept` / `reject` have never run against a real GitHub pull request, and how GitHub reports the `pull_request_target` run of the `cla` workflow for a fork is not known yet
(section 5). The first outside pull request is that test: run `gh-import verify` on it before trusting anything.
