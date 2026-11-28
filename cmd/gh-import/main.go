// SPDX-License-Identifier: AGPL-3.0-only

// Command gh-import decides whether a contributor's GitHub pull request may be imported into the primary repository.
//
//	gh-import verify -repo tftsr-llc/tftsr-osbc -pr 7 [-dir .] [-gitea-remote origin]
//	gh-import import -repo tftsr-llc/tftsr-osbc -pr 7 -sha <the verified head> -gitea-url https://<gitea> [-staging sarman/tftsr-osbc-import]
//	gh-import accept -repo tftsr-llc/tftsr-osbc -pr 7 -sha <the same commit> -gitea-url https://<gitea>
//	gh-import reject -repo tftsr-llc/tftsr-osbc -pr 7 -reason "why" -gitea-url https://<gitea>
//
// verify prints the verdict and exits 0 (may be imported), 1 (refused) or 2 (could not decide: bad arguments, an unreadable
// file or a failed lookup). Only a 0 is a pass. A pass prints the exact commit that was verified, which is also pinned in
// the clone under refs/gh-import/N/<commit>: the import step must take that commit and no other. It runs on the owner's
// machine with the owner's own gh and git logins. import verifies again, then pushes exactly that commit to the staging
// repository and opens a pull request there for the owner's review; it uses the staging bot's token (GH_IMPORT_STAGING_TOKEN, or
// `vault kv get` of tftsr/osbc/import-gitea when VAULT_ADDR is set), which can reach only the staging repository. The Gitea address must be
// the host of the primary remote, and the staging repository must differ from the primary one. The rules
// are in internal/ghimport and docs/PUBLIC-MIRROR.md.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/ghimport"
)

type config struct {
	repo, dir, remote string
	pr                int
}

// importConfig is what only the import needs.
type importConfig struct {
	sha, giteaURL, staging string
}

// rejectConfig is what only reject needs.
type rejectConfig struct {
	giteaURL, staging, reason string
}

// deps are the things tests replace.
type deps struct {
	verify   func(context.Context, config, ghimport.Policy, int) ghimport.Report
	load     func(context.Context, config) (version string, ledger ghimport.Ledger, tip string, err error)
	doImport func(context.Context, config, importConfig, ghimport.Policy) (ghimport.ImportResult, error)
	doAccept func(context.Context, config, importConfig, ghimport.Policy) (ghimport.AcceptResult, error)
	doReject func(context.Context, config, rejectConfig, ghimport.Policy) error
}

var repoRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`)

// say writes a line; a failure to write a message has nowhere to be reported.
func say(w io.Writer, format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }

// clean makes untrusted text safe to print on one line.
func clean(s string) string {
	q := fmt.Sprintf("%q", s)
	return strings.ReplaceAll(q[1:len(q)-1], "::", ":\\:")
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr, deps{verify: realVerify, load: realLoad, doImport: realImport, doAccept: realAccept, doReject: realReject}))
}

func realVerify(ctx context.Context, c config, p ghimport.Policy, n int) ghimport.Report {
	gh := &ghimport.GitHubCLI{Repo: c.repo, Branch: p.BaseBranch, Run: ghimport.ExecGH}
	git := &ghimport.LocalGit{Dir: c.dir, RemoteURL: "https://github.com/" + c.repo + ".git"}
	gitea := &ghimport.GiteaGit{Dir: c.dir, Remote: c.remote, Branch: p.BaseBranch}
	return ghimport.Verify(ctx, gh, git, gitea, p, n)
}

var (
	stagingRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`)
	shaArgRe  = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

// giteaToken reads the staging bot's token from the environment, or from Vault (the owner's own login) when VAULT_ADDR is set.
// It is never printed and never put on a command line.
func giteaToken(ctx context.Context) (string, error) {
	// A name specific to this tool: a generic GITEA_TOKEN is often the owner's own, far more powerful token (or one a CI system injects).
	if t := strings.TrimSpace(os.Getenv("GH_IMPORT_STAGING_TOKEN")); t != "" {
		return t, nil
	}
	if os.Getenv("VAULT_ADDR") == "" {
		return "", fmt.Errorf("no token: set GH_IMPORT_STAGING_TOKEN, or VAULT_ADDR and a Vault login so the tool can read tftsr/osbc/import-gitea")
	}
	out, err := exec.CommandContext(ctx, "vault", "kv", "get", "-field=GITEA_TOKEN", "tftsr/osbc/import-gitea").Output() //nolint:gosec // fixed arguments
	if err != nil {
		return "", fmt.Errorf("cannot read the token from Vault: %w", err)
	}
	if t := strings.TrimSpace(string(out)); t != "" {
		return t, nil
	}
	return "", fmt.Errorf("the Vault entry has no token")
}

// stagingSetup checks the target before anything is built on it and returns the staging API client (with the bot's token), the
// staging push URL and the primary repository's owner/name.
func stagingSetup(ctx context.Context, c config, giteaURL, staging string) (*ghimport.GiteaAPI, string, string, string, error) {
	// The primary repository is known from the clone's own remote: the Gitea address must be its host (a mistyped or look-alike host will
	// receive the token with the first request), and the staging repository must not be the primary one.
	host, primary, err := ghimport.PrimaryRemote(ctx, c.dir, c.remote)
	if err != nil {
		return nil, "", "", "", fmt.Errorf("cannot tell which repository is the primary one: %w", err)
	}
	if !ghimport.SameHost(giteaURL, host) {
		return nil, "", "", "", fmt.Errorf("-gitea-url %q is not on the primary remote's host %q", clean(giteaURL), clean(host))
	}
	token, err := giteaToken(ctx)
	if err != nil {
		return nil, "", "", "", err
	}
	api := &ghimport.GiteaAPI{BaseURL: giteaURL, Token: token, Repo: staging}
	return api, strings.TrimRight(giteaURL, "/") + "/" + staging + ".git", token, primary, nil
}

func realAccept(ctx context.Context, c config, ic importConfig, p ghimport.Policy) (ghimport.AcceptResult, error) {
	api, _, _, _, err := stagingSetup(ctx, c, ic.giteaURL, ic.staging)
	if err != nil {
		return ghimport.AcceptResult{}, err
	}
	gh := &ghimport.GitHubCLI{Repo: c.repo, Branch: p.BaseBranch, Run: ghimport.ExecGH}
	lg := &ghimport.LocalGit{Dir: c.dir, RemoteURL: "https://github.com/" + c.repo + ".git"}
	gitea := &ghimport.GiteaGit{Dir: c.dir, Remote: c.remote, Branch: p.BaseBranch}
	verify := func(ctx context.Context) ghimport.Report { return ghimport.Verify(ctx, gh, lg, gitea, p, c.pr) }
	owner := &ghimport.OwnerGit{Dir: c.dir, Remote: c.remote}
	return ghimport.Accept(ctx, verify, api, owner, gh, ghimport.AcceptParams{PR: c.pr, SHA: ic.sha, StagingBranchPrefix: "gh-pr-", GitHubRepo: c.repo, Now: time.Now()})
}

func realReject(ctx context.Context, c config, rc rejectConfig, p ghimport.Policy) error {
	api, _, _, _, err := stagingSetup(ctx, c, rc.giteaURL, rc.staging)
	if err != nil {
		return err
	}
	gh := &ghimport.GitHubCLI{Repo: c.repo, Branch: p.BaseBranch, Run: ghimport.ExecGH}
	return ghimport.Reject(ctx, api, gh, ghimport.RejectParams{PR: c.pr, StagingBranchPrefix: "gh-pr-", Reason: rc.reason})
}

func realImport(ctx context.Context, c config, ic importConfig, p ghimport.Policy) (ghimport.ImportResult, error) {
	api, pushURL, token, primary, err := stagingSetup(ctx, c, ic.giteaURL, ic.staging)
	if err != nil {
		return ghimport.ImportResult{}, err
	}
	gh := &ghimport.GitHubCLI{Repo: c.repo, Branch: p.BaseBranch, Run: ghimport.ExecGH}
	lg := &ghimport.LocalGit{Dir: c.dir, RemoteURL: "https://github.com/" + c.repo + ".git"}
	gitea := &ghimport.GiteaGit{Dir: c.dir, Remote: c.remote, Branch: p.BaseBranch}
	push := &ghimport.GitPusher{Dir: c.dir, URL: pushURL, Token: token}
	verify := func(ctx context.Context) ghimport.Report { return ghimport.Verify(ctx, gh, lg, gitea, p, c.pr) }
	return ghimport.Import(ctx, verify, lg, api, push, ghimport.ImportParams{PR: c.pr, SHA: ic.sha, StagingBranchPrefix: "gh-pr-", StagingRepo: ic.staging, PrimaryRepo: primary, GitHubRepo: c.repo})
}

// realLoad reads the CLA version and the ledger from the primary repository's main commit (see ghimport.LoadCLA) and returns that commit.
func realLoad(ctx context.Context, c config) (string, ghimport.Ledger, string, error) {
	return ghimport.LoadCLA(ctx, c.dir, c.remote)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, d deps) int {
	if len(args) == 0 || (args[0] != "verify" && args[0] != "import" && args[0] != "accept" && args[0] != "reject") {
		say(stderr, "usage: gh-import verify -repo owner/name -pr N [-dir .] [-gitea-remote origin]\n       gh-import import|accept -repo owner/name -pr N -sha COMMIT -gitea-url https://HOST [-staging owner/name]\n       gh-import reject -repo owner/name -pr N -reason TEXT -gitea-url https://HOST [-staging owner/name]\n")
		return 2
	}
	doImport := args[0] == "import" || args[0] == "accept"
	doAccept := args[0] == "accept"
	doReject := args[0] == "reject"
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c config
	fs.StringVar(&c.repo, "repo", "", "the public GitHub repository, owner/name (only the project's own is accepted)")
	fs.StringVar(&c.dir, "dir", ".", "a clone of the primary repository")
	fs.StringVar(&c.remote, "gitea-remote", "origin", "the primary repository's remote name or URL (never GitHub)")
	fs.IntVar(&c.pr, "pr", 0, "the pull request number")
	var ic importConfig
	var rc rejectConfig
	if doImport {
		fs.StringVar(&ic.sha, "sha", "", "the verified head commit that `verify` printed: anything else is refused")
		fs.StringVar(&ic.giteaURL, "gitea-url", "", "the primary Gitea's https address")
		fs.StringVar(&ic.staging, "staging", "sarman/tftsr-osbc-import", "the staging repository")
	}
	if doReject {
		fs.StringVar(&rc.giteaURL, "gitea-url", "", "the primary Gitea's https address")
		fs.StringVar(&rc.staging, "staging", "sarman/tftsr-osbc-import", "the staging repository")
		fs.StringVar(&rc.reason, "reason", "", "why the pull request is not accepted: it is posted to the contributor")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	p := ghimport.DefaultPolicy()
	if !repoRe.MatchString(c.repo) || !p.RepoAllowed(c.repo) {
		say(stderr, "gh-import: -repo must be one of the project's own repositories (%s)\n", strings.Join(p.Repos, ", "))
		return 2
	}
	if c.pr <= 0 {
		say(stderr, "gh-import: -pr must be a positive pull request number\n")
		return 2
	}
	if doImport {
		if !shaArgRe.MatchString(ic.sha) || !stagingRe.MatchString(ic.staging) || !strings.HasPrefix(ic.giteaURL, "https://") {
			say(stderr, "gh-import: import needs -sha (the full commit id verify printed), -gitea-url https://... and a staging owner/name\n")
			return 2
		}
	}
	if doReject {
		if !strings.HasPrefix(rc.giteaURL, "https://") || !stagingRe.MatchString(rc.staging) || strings.TrimSpace(rc.reason) == "" {
			say(stderr, "gh-import: reject needs -reason (the contributor is owed one), -gitea-url https://... and a staging owner/name\n")
			return 2
		}
		if err := d.doReject(ctx, c, rc, ghimport.DefaultPolicy()); err != nil {
			say(stdout, "NOT REJECTED: %s\n", clean(err.Error()))
			return 1
		}
		say(stdout, "REJECTED: pull request %d of %s is closed with your reason, and its staging pull request too.\n", c.pr, c.repo)
		return 0
	}
	version, ledger, tip, err := d.load(ctx, c)
	if err != nil {
		say(stderr, "gh-import: %v\n", err)
		return 2
	}
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+$`).MatchString(version) {
		say(stderr, "gh-import: the CLA version %q is malformed or empty\n", clean(version))
		return 2
	}
	p.Version = version
	p.Ledger = ledger
	p.LedgerTip = tip

	if doAccept {
		res, err := d.doAccept(ctx, c, ic, p)
		if err != nil {
			say(stdout, "NOT FULLY ACCEPTED: %s\n", clean(err.Error()))
			if res.Head != "" {
				say(stdout, "  The commit %s is already in the primary's main. Run the same accept command again to finish the closing steps.\n", res.Head)
			}
			return 1
		}
		say(stdout, "ACCEPTED: pull request %d of %s is merged into the primary's main (commit %s) and closed on GitHub with a comment.\n  Run scripts/mirror-to-github.sh to publish it.\n", c.pr, c.repo, res.Head)
		if res.RecordPull != "" {
			say(stdout, "  Review and merge the pull request that records the contributor: %s\n", clean(res.RecordPull))
		}
		return 0
	}
	if doImport {
		res, err := d.doImport(ctx, c, ic, p)
		if err != nil {
			say(stdout, "NOT IMPORTED: %s\n", clean(err.Error()))
			return 1
		}
		say(stdout, "IMPORTED: pull request %d of %s is in the staging repository.\n  branch : %s\n  head   : %s\n  review : %s\n", c.pr, c.repo, clean(res.Branch), res.Head, clean(res.URL))
		return 0
	}
	rep := d.verify(ctx, c, p, c.pr)
	if !rep.OK {
		say(stdout, "REFUSED: pull request %d of %s may not be imported:\n", c.pr, c.repo)
		for _, pr := range rep.Problems {
			say(stdout, "  - %s\n", clean(pr))
		}
		return 1
	}
	say(stdout, "OK: pull request %d of %s may be imported.\n", c.pr, c.repo)
	say(stdout, "  verified head : %s (pinned as refs/gh-import/%d/%s; import exactly this commit)\n", rep.Head, c.pr, rep.Head)
	say(stdout, "  main          : %s (the same on GitHub and in the primary repository)\n", rep.Base)
	say(stdout, "  ci            : run %d, attempt %d, all jobs succeeded\n", rep.CIRun.ID, rep.CIRun.RunAttempt)
	say(stdout, "  commits       : %d\n", len(rep.Commits))
	say(stdout, "  files changed : %d\n", len(rep.Files))
	for _, f := range rep.Files {
		say(stdout, "      %s\n", clean(f))
	}
	say(stdout, "  WARNING: every Go file can run code when you run go test, make or the linter on it (init functions, TestMain, cgo). Do NOT run them on this commit until you have read every Go file listed below.\n")
	if len(rep.Review) > 0 {
		say(stdout, "  READ THESE FIRST (all Go files and test fixtures; they also run on the internal runner after the import, and a green GitHub run says nothing about them):\n")
		for _, f := range rep.Review {
			say(stdout, "      %s\n", clean(f))
		}
	}
	if e := rep.NewSignatory; e != nil {
		line, err := ghimport.FormatLedgerLine(*e, time.Now().UTC().Format("2006-01-02"), fmt.Sprintf("https://github.com/%s/pull/%d", c.repo, c.pr))
		if err != nil {
			say(stderr, "gh-import: cannot format the ledger line: %v\n", err)
			return 2
		}
		verb := "append"
		if _, exists := ledger[e.ID]; exists {
			verb = "replace the existing line for this id in"
		}
		say(stdout, "New signatory: %s cla/github/ledger.txt (in the change that records the contributor) with:\n  %s\n", verb, line)
	}
	return 0
}
