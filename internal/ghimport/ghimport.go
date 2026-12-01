// SPDX-License-Identifier: AGPL-3.0-only

// Package ghimport decides whether a contributor's GitHub pull request may be imported into the project's primary
// repository, and (in later steps) carries it across. The decision is the whole point: every rule fails closed, and
// nothing a contributor writes is trusted as proof on its own. The owner's machine re-checks the CLA rules with
// trusted code and lists (internal/clacheck), matches people by their numeric GitHub id (a login can be renamed and
// claimed by someone else), requires GitHub's own CI run for the exact head commit to have succeeded in every expected
// job, and refuses any change to the files that make those checks meaningful: a fork can rewrite its own workflow or
// Makefile to "true" and still get a green run, so only the owner's review of such a change can be trusted.
// See docs/PUBLIC-MIRROR.md.
package ghimport

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/clacheck"
)

// PullRequest is what the tool needs to know about a pull request, as GitHub reports it.
type PullRequest struct {
	Number      int
	Title       string
	URL         string // the pull request's address on GitHub
	State       string // "open" or "closed"
	Merged      bool
	Draft       bool
	BaseRef     string
	HeadSHA     string
	HeadRepo    string // owner/name of the repository the head lives in (the fork)
	HeadRef     string // the branch of the fork the pull request comes from
	AuthorLogin string
	AuthorID    int64
	Body        string
	Commits     int // GitHub's own count of the pull request's commits
}

// PRCommit is one commit of the pull request. AuthorID is 0 when the commit's author address is not linked to a GitHub account.
type PRCommit struct {
	SHA         string
	AuthorLogin string
	AuthorID    int64
	AuthorEmail string
	Message     string
	Parents     int
}

// Comment is a comment on the pull request.
type Comment struct {
	Login string
	Body  string
}

// Run is one GitHub Actions workflow run.
type Run struct {
	ID           int64
	Path         string // the workflow file, for example .github/workflows/ci.yml
	Event        string
	Status       string
	Conclusion   string
	HeadSHA      string
	HeadRepo     string
	HeadBranch   string
	PullRequests []int
	RunNumber    int
	RunAttempt   int
}

// Change is one changed path with its new file mode ("100644" a file, "120000" a symlink, "160000" a submodule).
type Change struct {
	Path string
	Mode string
}

// Job is one job of a run.
type Job struct {
	Name       string
	Conclusion string
}

// GitHub is the read-only view of GitHub the gate needs.
type GitHub interface {
	PullRequest(ctx context.Context, n int) (PullRequest, error)
	Commits(ctx context.Context, n int) ([]PRCommit, error)
	Comments(ctx context.Context, n int) ([]Comment, error)
	// WorkflowRuns lists runs of one workflow file for one event; a non-empty headSHA narrows the list on GitHub's side.
	WorkflowRuns(ctx context.Context, path, event, headSHA string) ([]Run, error)
	Jobs(ctx context.Context, runID int64) ([]Job, error)
	MainTip(ctx context.Context) (string, error)
	// PullsFromHead lists every pull request (any state) whose head is this branch of this fork.
	PullsFromHead(ctx context.Context, headRepo, headRef string) ([]int, error)
}

// Git reads the pull request's commits on the owner's machine.
type Git interface {
	// FetchPullHead fetches refs/pull/N/head and returns the commit id it points at.
	FetchPullHead(ctx context.Context, n int) (string, error)
	// ChangedFiles lists every path that differs between base and head, renames listed as both paths.
	ChangedFiles(ctx context.Context, base, head string) ([]Change, error)
	// CommitChanges lists the paths one commit changes against its first parent.
	CommitChanges(ctx context.Context, sha string) ([]Change, error)
	// TreePaths lists every path of a commit's tree.
	TreePaths(ctx context.Context, commit string) ([]string, error)
	// Pin keeps the verified commit under a private ref, so a later fetch cannot replace it.
	Pin(ctx context.Context, ref, sha string) error
	IsAncestor(ctx context.Context, ancestor, descendant string) (bool, error)
}

// Gitea is the primary repository.
type Gitea interface {
	GiteaMainTip(ctx context.Context) (string, error)
}

// LedgerEntry records that a person, identified by numeric GitHub id, accepted a CLA version.
type LedgerEntry struct {
	ID      int64
	Login   string // informational: the login at the time
	Kind    string // "individual" or "corporate" (a designee of a corporate CLA)
	Version string
}

// Ledger maps a numeric GitHub user id to the CLA it accepted.
type Ledger map[int64]LedgerEntry

// Policy is everything the gate is configured with.
type Policy struct {
	Repos               []string // the only public repositories the tool works on
	BaseBranch          string
	CIPath              string
	CLAPath             string
	CIJobs              []string // exactly these jobs must have run and succeeded
	AllowPrefixes       []string // only paths under these (a directory ending in /, or a file) are imported as they are
	DenyPrefixes        []string // ... except under these
	DenyNames           []string // ... and except files with these names anywhere (lower case)
	DenyNameParts       []string // ... and except paths that contain one of these (lower case): prices are internal, whatever the file is called
	CodeExt             []string // under cmd/, internal/ and test/ only these extensions (lower case) are imported; testdata/ may hold anything but code
	DocExt              []string // under docs/ only these
	MaxCommits          int
	Version             string // the current CLA version
	Ledger              Ledger
	RequireGitHubCLARun bool
	// LedgerTip is the primary repository's main COMMIT the CLA version and ledger were read from; it must be the main that was verified.
	LedgerTip string
}

// DefaultPolicy is the policy for this repository.
//
// Deny by default: a contributor's change is imported as it is only when every path is under an area of product code or
// documentation. Everything else (workflows, the Makefile and its GNU variants, go.mod and go.work, vendor, packaging,
// the CLA lists, CODEOWNERS (Gitea reads a root file before .gitea/), editor, Claude Code and git configuration, any
// path with a dot-component, any new root file) is re-authored by the owner, because it decides what the checks mean or
// runs on the owner's machine. Product code that enforces licensing, the hygiene and CLA tools, the bill of materials
// and this tool are denied too.
func DefaultPolicy() Policy {
	return Policy{
		Repos:         []string{"tftsr-llc/tftsr-osbc"},
		BaseBranch:    "main",
		CIPath:        ".github/workflows/ci.yml",
		CLAPath:       ".github/workflows/cla.yml",
		CIJobs:        []string{"go", "integration"},
		AllowPrefixes: []string{"cmd/", "internal/", "docs/", "test/", "README.md"},
		DenyPrefixes: []string{"cmd/cla-check/", "cmd/gh-import/", "internal/hygiene/", "internal/clacheck/", "internal/ghimport/",
			"internal/license/", "docs/bom/",
			// policy, legal and pricing documents are the owner's words
			"docs/licensing.md", "docs/code-licensing.md", "docs/license-v2.md", "docs/pricing.md", "docs/pricing-research.md", "docs/branding.md",
			"docs/public-mirror.md", "docs/fleet-management.md", "docs/roadmap.md"},
		DenyNameParts: []string{"pric"},
		DenyNames: []string{"makefile", "gnumakefile", "go.mod", "go.sum", "go.work", "go.work.sum", "codeowners", "dockerfile", "containerfile",
			"license", "notice", "claude.md", "agents.md"},
		CodeExt:    []string{".go", ".md", ".txt", ".json", ".cfg", ".golden"},
		DocExt:     []string{".md", ".txt", ".png", ".jpg", ".svg", ".drawio"},
		MaxCommits: 250,
		// GitHub's pull_request_target runs carry the BASE commit and, for forks, no pull request list, so a lookup of the
		// run cannot be tied to the pull request with certainty (to be confirmed on the first real fork pull request).
		// The owner-side re-check of the CLA rules below is the authority; this lookup is an extra signal only.
		RequireGitHubCLARun: false,
	}
}

// RepoAllowed reports whether repo is one the tool may work on (a typo-squatted repository would answer every question as the attacker likes).
func (p Policy) RepoAllowed(repo string) bool {
	for _, r := range p.Repos {
		if strings.EqualFold(r, repo) {
			return true
		}
	}
	return false
}

var lowerDirRe = regexp.MustCompile(`^[a-z0-9._-]+$`)

// executableExt are never imported anywhere, even inside testdata: they are linked or run by the Go tool or the shell.
var executableExt = map[string]bool{".syso": true, ".c": true, ".h": true, ".s": true, ".cc": true, ".cpp": true, ".cxx": true, ".m": true, ".f": true,
	".f90": true, ".swig": true, ".swigcxx": true, ".sh": true, ".bash": true, ".zsh": true, ".py": true, ".pl": true, ".rb": true, ".js": true, ".ps1": true,
	".bat": true, ".cmd": true, ".so": true, ".dylib": true, ".dll": true, ".exe": true, ".a": true, ".o": true}

func ext(path string) string {
	base := path[strings.LastIndex(path, "/")+1:]
	if i := strings.LastIndex(base, "."); i > 0 {
		return strings.ToLower(base[i:])
	}
	return ""
}

// pathProblem says why a changed path may not be imported as it is ("" when it may). Allowed areas are matched EXACTLY (a
// lower-case Internal/ is a different directory on Linux and the same one on the owner's Mac); the deny rules are case-folded.
func (p Policy) pathProblem(c Change) string {
	path := c.Path
	if path == "" || strings.HasPrefix(path, "/") || strings.Contains(path, "//") {
		return "has an unusual path"
	}
	for _, r := range path {
		if r < 0x21 || r > 0x7e {
			return "has unusual characters in its path (control, space or non-ASCII)"
		}
	}
	lower := strings.ToLower(path)
	comps := strings.Split(path, "/")
	for i, comp := range comps {
		if comp == ".." || comp == "." || comp == "" {
			return "has an unusual path (a . or .. component)"
		}
		if strings.HasPrefix(comp, ".") {
			return "is outside the areas imported as they are (a path with a dot-component: hidden configuration)"
		}
		if i < len(comps)-1 && !lowerDirRe.MatchString(comp) {
			return "has a directory name that is not lower case (it could collide with another directory on a case-insensitive file system): use lower-case directory names"
		}
	}
	// Only plain files: an allowlist of modes (a deleted path was judged by what it was).
	if c.Mode != "100644" {
		return fmt.Sprintf("has mode %q: only plain non-executable files are imported (not a symlink, a submodule, an executable or a tree)", safe(c.Mode))
	}
	base := lower[strings.LastIndex(lower, "/")+1:]
	for _, n := range p.DenyNames {
		if base == n {
			return "is outside the areas imported as they are (" + n + " decides what the checks or the build mean)"
		}
	}
	for _, part := range p.DenyNameParts {
		if strings.Contains(lower, part) {
			return "is outside the areas imported as they are (a path that names prices: they are internal)"
		}
	}
	for _, d := range p.DenyPrefixes {
		ld := strings.ToLower(d)
		if lower == strings.TrimSuffix(ld, "/") || strings.HasPrefix(lower, ld) {
			return "is outside the areas imported as they are (" + d + " is re-authored by the owner)"
		}
	}
	allowed := ""
	for _, a := range p.AllowPrefixes {
		if path == a || (strings.HasSuffix(a, "/") && strings.HasPrefix(path, a)) {
			allowed = a
			break
		}
	}
	if allowed == "" {
		return "is outside the areas imported as they are"
	}
	e := ext(path)
	if executableExt[e] {
		return "is not an allowed kind of file (" + e + " is linked or run by the build)"
	}
	inTestdata := strings.Contains("/"+lower, "/testdata/")
	switch {
	case allowed == "docs/":
		if !contains(p.DocExt, e) {
			return "is not an allowed kind of file under docs/ (allowed: " + strings.Join(p.DocExt, " ") + ")"
		}
	case allowed == "README.md":
	case inTestdata:
	default:
		if !contains(p.CodeExt, e) {
			return "is not an allowed kind of file under " + allowed + " (allowed: " + strings.Join(p.CodeExt, " ") + ")"
		}
	}
	return ""
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Report is the verdict. When OK, it carries exactly what was verified: the import step must take this head and refuse any other.
type Report struct {
	OK       bool
	Problems []string
	// NewSignatory is set when the pull request's author accepted the CLA in this pull request and is not in the ledger at the current version:
	// the tool records them when the pull request is merged.
	NewSignatory *LedgerEntry
	Title        string // the pull request's title as GitHub shows it (untrusted text)
	AuthorLogin  string
	Head         string   // the verified head commit (also pinned under refs/gh-import/N/HEAD)
	Base         string   // main, identical on GitHub and in the primary repository, when it was verified
	CIRun        Run      // the ci run that proved the head
	Commits      []string // the commits, in GitHub's order
	Files        []string // every changed path
	Review       []string // changed files that run on the internal runner after import: the owner reads these first
	At           time.Time
}

var coAuthorRe = regexp.MustCompile(`(?im)^\s*co-?(authored|developed)-?by\s*:`)

// safe makes untrusted text printable on one line: quoted escapes, and "::" defused so it cannot form a workflow command.
func safe(s string) string {
	q := fmt.Sprintf("%q", s)
	if r := []rune(q); len(r) > 200 {
		q = string(r[:200]) + "..."
	}
	return strings.ReplaceAll(q[1:len(q)-1], "::", ":\\:")
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// verdict collects the problems and the facts that were verified.
type verdict struct {
	problems []string
	rep      Report
}

func (v *verdict) addf(format string, a ...any) {
	v.problems = append(v.problems, fmt.Sprintf(format, a...))
}

// Verify applies every rule to pull request n. It never returns OK after a lookup that failed. When it returns OK the
// verified head is pinned under refs/gh-import/N/<sha> and the Report carries what was verified.
func Verify(ctx context.Context, gh GitHub, git Git, gitea Gitea, p Policy, n int) Report {
	v := &verdict{}
	finish := func() Report {
		r := v.rep
		r.Problems = v.problems
		r.OK = len(v.problems) == 0
		if !r.OK {
			r.NewSignatory, r.Head, r.Base, r.Commits, r.Files, r.Review, r.CIRun = nil, "", "", nil, nil, nil, Run{}
		}
		return r
	}
	v.rep.At = time.Now().UTC()

	pr, err := gh.PullRequest(ctx, n)
	if err != nil {
		v.addf("cannot read pull request %d: %v", n, err)
		return finish()
	}
	if pr.State != "open" || pr.Merged {
		v.addf("pull request %d is not open (state %s, merged %t)", n, safe(pr.State), pr.Merged)
	}
	if pr.Draft {
		v.addf("pull request %d is a draft", n)
	}
	if pr.BaseRef != p.BaseBranch {
		v.addf("the base branch is %s, not %s", safe(pr.BaseRef), p.BaseBranch)
	}
	if fetched, err := git.FetchPullHead(ctx, n); err != nil {
		v.addf("cannot fetch the pull request's head: %v", err)
	} else if !strings.EqualFold(fetched, pr.HeadSHA) {
		v.addf("the head commit changed while it was being read (API says %s, the fetch gave %s): run again", short(pr.HeadSHA), short(fetched))
	}
	v.rep.Head = strings.ToLower(pr.HeadSHA)
	v.rep.Title, v.rep.AuthorLogin = pr.Title, pr.AuthorLogin

	commits := v.commits(ctx, gh, p, pr)
	v.people(ctx, gh, p, pr, commits)
	v.ci(ctx, gh, p, pr)
	if p.RequireGitHubCLARun {
		v.claRun(ctx, gh, p, pr)
	}
	v.files(ctx, gh, git, gitea, p, pr)
	v.ownBranch(ctx, gh, pr)

	// The pull request must be what it was at the start: a push or a close in between voids every answer above.
	if again, err := gh.PullRequest(ctx, n); err != nil {
		v.addf("cannot read pull request %d again at the end: %v", n, err)
	} else if !strings.EqualFold(again.HeadSHA, pr.HeadSHA) || again.State != "open" || again.Merged {
		v.addf("pull request %d changed while it was being checked (head %s, state %s): run again", n, short(again.HeadSHA), safe(again.State))
	}
	if len(v.problems) == 0 {
		// Keep exactly the verified commit: a later fetch of the pull request reference cannot replace it.
		if err := git.Pin(ctx, fmt.Sprintf("refs/gh-import/%d/%s", n, v.rep.Head), v.rep.Head); err != nil {
			v.addf("cannot pin the verified head: %v", err)
		}
	}
	return finish()
}

func (v *verdict) commits(ctx context.Context, gh GitHub, p Policy, pr PullRequest) []PRCommit {
	if pr.Commits <= 0 {
		v.addf("GitHub reports no commit count for the pull request: it cannot be checked for completeness")
	}
	commits, err := gh.Commits(ctx, pr.Number)
	if err != nil {
		v.addf("cannot list the pull request's commits: %v", err)
		return nil
	}
	if len(commits) > p.MaxCommits {
		v.addf("the pull request has more than %d commits; ask the contributor to split it", p.MaxCommits)
		return commits
	}
	if pr.Commits > 0 && len(commits) != pr.Commits {
		v.addf("fetched %d of %d commits: the list is incomplete", len(commits), pr.Commits)
	}
	seen := map[string]bool{}
	for _, c := range commits {
		seen[strings.ToLower(c.SHA)] = true
		v.rep.Commits = append(v.rep.Commits, strings.ToLower(c.SHA))
	}
	if len(seen) != len(commits) {
		v.addf("the commit list repeats a commit (%d distinct of %d)", len(seen), len(commits))
	}
	if !seen[strings.ToLower(pr.HeadSHA)] {
		v.addf("the head commit %s is not in the commit list", short(pr.HeadSHA))
	}
	return commits
}

// people matches the author to the CLA ledger by numeric id, and re-runs the CLA rules with trusted code.
func (v *verdict) people(ctx context.Context, gh GitHub, p Policy, pr PullRequest, commits []PRCommit) {
	comments, err := gh.Comments(ctx, pr.Number)
	if err != nil {
		v.addf("cannot read the pull request's comments: %v", err)
	}
	in := clacheck.Input{
		Author:      pr.AuthorLogin,
		Body:        pr.Body,
		Version:     p.Version,
		Signatories: map[string]string{},
		Corporate:   map[string]bool{},
		Exempt:      map[string]bool{},
	}
	for _, c := range comments {
		in.Comments = append(in.Comments, clacheck.Comment{Login: c.Login, Body: c.Body})
	}
	for _, c := range commits {
		in.Commits = append(in.Commits, clacheck.Commit{SHA: c.SHA, AuthorEmail: c.AuthorEmail, Message: c.Message, Parents: c.Parents})
		if coAuthorRe.MatchString(c.Message) {
			v.addf("commit %s has a co-author trailer (Co-authored-by or Co-developed-by): a co-author cannot be matched to a CLA; they must open their own pull request", short(c.SHA))
		}
		switch {
		case c.AuthorID == 0:
			v.addf("commit %s has an author with no GitHub account (%s): cannot be matched to a CLA", short(c.SHA), safe(c.AuthorEmail))
		case pr.AuthorID == 0 || c.AuthorID != pr.AuthorID:
			// A commit whose author address belongs to a ledger member is credited to them by GitHub whatever they consented to
			// (the sign-off line can be typed by anyone), so an import takes only the pull request author's own commits.
			v.addf("commit %s is by %s, someone other than the pull request's author %s: an import takes only the author's own commits; the other person opens their own pull request",
				short(c.SHA), safe(c.AuthorLogin), safe(pr.AuthorLogin))
		}
	}
	if pr.AuthorID == 0 {
		v.addf("the pull request's author has no GitHub account id")
	}
	entry, inLedger := p.Ledger[pr.AuthorID]
	if inLedger && entry.Kind == "corporate" {
		in.Corporate[pr.AuthorLogin] = true // may post the corporate sentence for a newer version
	}
	current := inLedger && entry.Version == p.Version
	if current {
		in.Signatories[pr.AuthorLogin] = entry.Version
	}
	res := clacheck.Check(in)
	for _, pb := range res.Problems {
		v.addf("CLA check: %s", pb)
	}
	if res.OK && !current {
		kind := "individual"
		if inLedger && entry.Kind == "corporate" {
			kind = "corporate"
		}
		v.rep.NewSignatory = &LedgerEntry{ID: pr.AuthorID, Login: pr.AuthorLogin, Kind: kind, Version: p.Version}
	}
}

// newest picks the run with the highest run number, then the highest attempt.
func newest(runs []Run) Run {
	sort.Slice(runs, func(i, j int) bool {
		if runs[i].RunNumber != runs[j].RunNumber {
			return runs[i].RunNumber > runs[j].RunNumber
		}
		return runs[i].RunAttempt > runs[j].RunAttempt
	})
	return runs[0]
}

func (v *verdict) ci(ctx context.Context, gh GitHub, p Policy, pr PullRequest) {
	all, err := gh.WorkflowRuns(ctx, p.CIPath, "pull_request", pr.HeadSHA)
	if err != nil {
		v.addf("cannot list the ci runs: %v", err)
		return
	}
	var runs []Run
	for _, r := range all {
		// Match on the workflow's path, never its name (a fork can add another workflow called "ci"), and on the exact event,
		// commit, fork and branch of this pull request.
		if r.Path == p.CIPath && r.Event == "pull_request" && strings.EqualFold(r.HeadSHA, pr.HeadSHA) &&
			strings.EqualFold(r.HeadRepo, pr.HeadRepo) && r.HeadBranch == pr.HeadRef {
			runs = append(runs, r)
		}
	}
	if len(runs) == 0 {
		v.addf("there is no ci run (%s) for commit %s on branch %s of %s: ask the owner to approve the run, or wait for it", p.CIPath, short(pr.HeadSHA), safe(pr.HeadRef), safe(pr.HeadRepo))
		return
	}
	run := newest(runs)
	if run.Status != "completed" || run.Conclusion != "success" {
		v.addf("the newest ci run %d is %s/%s, not completed/success", run.ID, safe(run.Status), safe(run.Conclusion))
		return
	}
	jobs, err := gh.Jobs(ctx, run.ID)
	if err != nil {
		v.addf("cannot list the jobs of ci run %d: %v", run.ID, err)
		return
	}
	got := map[string]string{}
	for _, j := range jobs {
		if _, dup := got[j.Name]; dup {
			v.addf("ci job %s appears twice: a duplicate name could hide a failure", safe(j.Name))
		}
		got[j.Name] = j.Conclusion
	}
	for _, want := range p.CIJobs {
		switch c, ok := got[want]; {
		case !ok:
			v.addf("ci job %s did not run", want)
		case c != "success":
			v.addf("ci job %s is %s, not success (a skipped job proves nothing)", want, safe(c))
		}
		delete(got, want)
	}
	for name := range got {
		v.addf("ci run has an unexpected job %s: the workflow was changed", safe(name))
	}
	v.rep.CIRun = run
}

// claRun is an extra signal only (see DefaultPolicy): the owner-side re-check of the CLA rules is the authority.
func (v *verdict) claRun(ctx context.Context, gh GitHub, p Policy, pr PullRequest) {
	all, err := gh.WorkflowRuns(ctx, p.CLAPath, "pull_request_target", "")
	if err != nil {
		v.addf("cannot list the cla runs: %v", err)
		return
	}
	var runs []Run
	for _, r := range all {
		if r.Path != p.CLAPath || r.Event != "pull_request_target" {
			continue
		}
		for _, n := range r.PullRequests {
			if n == pr.Number {
				runs = append(runs, r)
				break
			}
		}
	}
	if len(runs) == 0 {
		v.addf("there is no GitHub cla run (%s) for pull request %d", p.CLAPath, pr.Number)
		return
	}
	if run := newest(runs); run.Status != "completed" || run.Conclusion != "success" {
		v.addf("the newest GitHub cla run %d is %s/%s, not completed/success", run.ID, safe(run.Status), safe(run.Conclusion))
	}
}

// ownBranch refuses a head that another pull request (any state, any base) also uses: the ci runs of that other pull request
// would otherwise be indistinguishable from this one's.
func (v *verdict) ownBranch(ctx context.Context, gh GitHub, pr PullRequest) {
	pulls, err := gh.PullsFromHead(ctx, pr.HeadRepo, pr.HeadRef)
	if err != nil {
		v.addf("cannot list the pull requests of branch %s: %v", safe(pr.HeadRef), err)
		return
	}
	if len(pulls) != 1 || pulls[0] != pr.Number {
		v.addf("another pull request uses branch %s of %s (or this one was not found among %v): ci runs cannot be tied to one pull request", safe(pr.HeadRef), safe(pr.HeadRepo), pulls)
	}
}

func (v *verdict) files(ctx context.Context, gh GitHub, git Git, gitea Gitea, p Policy, pr PullRequest) {
	ghMain, err := gh.MainTip(ctx)
	if err != nil {
		v.addf("cannot read GitHub's %s: %v", p.BaseBranch, err)
		return
	}
	giteaMain, err := gitea.GiteaMainTip(ctx)
	if err != nil {
		v.addf("cannot read the primary repository's %s: %v", p.BaseBranch, err)
		return
	}
	if !strings.EqualFold(ghMain, giteaMain) {
		v.addf("%s differs between GitHub (%s) and the primary repository (%s): wait for the mirror", p.BaseBranch, short(ghMain), short(giteaMain))
		return
	}
	v.rep.Base = strings.ToLower(ghMain)
	if ok, err := git.IsAncestor(ctx, ghMain, pr.HeadSHA); err != nil {
		v.addf("cannot compare with %s: %v", p.BaseBranch, err)
		return
	} else if !ok {
		v.addf("the pull request does not descend from the current %s: the contributor must rebase it (the checks then run again)", p.BaseBranch)
		return
	}
	if p.LedgerTip == "" || !strings.EqualFold(p.LedgerTip, ghMain) {
		v.addf("the CLA ledger was read from %s but the verified %s is %s: run again so the ledger and the verdict agree", short(p.LedgerTip), p.BaseBranch, short(ghMain))
	}
	changes, err := git.ChangedFiles(ctx, ghMain, pr.HeadSHA)
	if err != nil {
		v.addf("cannot list the changed files: %v", err)
		return
	}
	// The net diff hides a file that one commit adds and a later commit removes, yet the commits are history that is imported:
	// every commit is checked against its own parent as well.
	all := append([]Change{}, changes...)
	for _, sha := range v.rep.Commits {
		cs, err := git.CommitChanges(ctx, sha)
		if err != nil {
			v.addf("cannot list the changes of commit %s: %v", short(sha), err)
			return
		}
		all = append(all, cs...)
	}
	reported := map[string]bool{}
	for _, c := range all {
		if reported[c.Path+"\x00"+c.Mode] {
			continue
		}
		reported[c.Path+"\x00"+c.Mode] = true
		if why := p.pathProblem(c); why != "" {
			v.addf("%s %s: such a change is re-authored by the owner, not imported", safe(c.Path), why)
		}
	}
	for _, c := range changes {
		v.rep.Files = append(v.rep.Files, c.Path)
		l := strings.ToLower(c.Path)
		// Every Go file can run code when the owner runs go test, make or the linter (init functions, TestMain, cgo), and test
		// fixtures run on the internal runner after the import: a green GitHub run says nothing about any of them.
		if strings.HasSuffix(l, ".go") || strings.Contains("/"+l, "/testdata/") || strings.HasPrefix(l, "test/") {
			v.rep.Review = append(v.rep.Review, c.Path)
		}
	}
	// A path that differs from an existing one only in case is a different file on Linux and the same file on the owner's Mac.
	tree, err := git.TreePaths(ctx, ghMain)
	if err != nil {
		v.addf("cannot list the files of %s: %v", p.BaseBranch, err)
		return
	}
	folded := map[string]string{}
	for _, t := range tree {
		folded[strings.ToLower(t)] = t
	}
	seenNew := map[string]string{}
	for _, c := range all {
		f := strings.ToLower(c.Path)
		if existing, ok := folded[f]; ok && existing != c.Path {
			v.addf("%s collides with the existing %s on a case-insensitive file system", safe(c.Path), safe(existing))
		}
		if other, ok := seenNew[f]; ok && other != c.Path {
			v.addf("%s and %s differ only in case", safe(c.Path), safe(other))
		}
		seenNew[f] = c.Path
	}
}
