// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const (
	headSHA = "1111111111111111111111111111111111111111"
	mainSHA = "2222222222222222222222222222222222222222"
	accept  = "I have read the CLA (individual, version 1.0) and I agree."
)

// fake implements GitHub, Git and Gitea with canned answers; each test changes one thing.
type fake struct {
	prAfter   *PullRequest // returned from the second read of the pull request on, to simulate a push in between
	reads     int
	pr        PullRequest
	commits   []PRCommit
	comments  []Comment
	runs      []Run
	jobs      map[int64][]Job
	changed   []Change
	pulls     []int
	perCommit map[string][]Change // when set, the changes of each commit against its parent (default: changed)
	tree      []string            // the paths of main
	pullsArgs []string
	errAfter  error // returned by the second read of the pull request on
	pinned    []string
	ancestor  bool
	fetched   string
	ghMain    string
	giteaMain string
	err       map[string]error
}

func (f *fake) fail(name string) error { return f.err[name] }

func (f *fake) PullRequest(context.Context, int) (PullRequest, error) {
	f.reads++
	if f.errAfter != nil && f.reads > 1 {
		return PullRequest{}, f.errAfter
	}
	if f.prAfter != nil && f.reads > 1 {
		return *f.prAfter, f.fail("pr")
	}
	return f.pr, f.fail("pr")
}
func (f *fake) Commits(context.Context, int) ([]PRCommit, error) { return f.commits, f.fail("commits") }
func (f *fake) Comments(context.Context, int) ([]Comment, error) {
	return f.comments, f.fail("comments")
}

// WorkflowRuns returns EVERY run, unfiltered: the code under test must do its own matching on path, event, commit and fork.
func (f *fake) WorkflowRuns(context.Context, string, string, string) ([]Run, error) {
	return f.runs, f.fail("runs")
}
func (f *fake) PullsFromHead(_ context.Context, repo, ref string) ([]int, error) {
	f.pullsArgs = append(f.pullsArgs, repo+" "+ref)
	return f.pulls, f.fail("pulls")
}
func (f *fake) CommitChanges(_ context.Context, sha string) ([]Change, error) {
	if f.perCommit != nil {
		return f.perCommit[sha], f.fail("commitchanges")
	}
	return f.changed, f.fail("commitchanges")
}
func (f *fake) TreePaths(context.Context, string) ([]string, error) { return f.tree, f.fail("tree") }
func (f *fake) Pin(_ context.Context, ref, sha string) error {
	f.pinned = append(f.pinned, ref+" "+sha)
	return f.fail("pin")
}
func (f *fake) Jobs(_ context.Context, id int64) ([]Job, error) { return f.jobs[id], f.fail("jobs") }
func (f *fake) MainTip(context.Context) (string, error)         { return f.ghMain, f.fail("ghmain") }
func (f *fake) FetchPullHead(context.Context, int) (string, error) {
	return f.fetched, f.fail("fetch")
}
func (f *fake) ChangedFiles(context.Context, string, string) ([]Change, error) {
	return f.changed, f.fail("changed")
}
func (f *fake) IsAncestor(context.Context, string, string) (bool, error) {
	return f.ancestor, f.fail("ancestor")
}
func (f *fake) GiteaMainTip(context.Context) (string, error) { return f.giteaMain, f.fail("giteamain") }

func good() *fake {
	return &fake{
		pr: PullRequest{Number: 7, State: "open", BaseRef: "main", HeadSHA: headSHA, HeadRepo: "someone/fork", HeadRef: "my-branch", AuthorLogin: "newbie", AuthorID: 4242, Commits: 1},
		commits: []PRCommit{{SHA: headSHA, AuthorLogin: "newbie", AuthorID: 4242, AuthorEmail: "n@example.org",
			Message: "fix: a thing\n\nSigned-off-by: N <n@example.org>", Parents: 1}},
		comments: []Comment{{Login: "newbie", Body: accept}},
		runs: []Run{
			{ID: 10, Path: ".github/workflows/ci.yml", Event: "pull_request", Status: "completed", Conclusion: "success", HeadSHA: headSHA, HeadRepo: "someone/fork", HeadBranch: "my-branch", RunNumber: 3, RunAttempt: 1},
			{ID: 11, Path: ".github/workflows/cla.yml", Event: "pull_request_target", Status: "completed", Conclusion: "success", PullRequests: []int{7}, RunNumber: 5, RunAttempt: 1},
		},
		jobs:      map[int64][]Job{10: {{Name: "go", Conclusion: "success"}, {Name: "integration", Conclusion: "success"}}},
		changed:   files("internal/render/kamailio.go", "docs/EMERGENCY.md"),
		pulls:     []int{7},
		ancestor:  true,
		fetched:   headSHA,
		ghMain:    mainSHA,
		giteaMain: mainSHA,
		err:       map[string]error{},
	}
}

func files(paths ...string) []Change {
	var out []Change
	for _, p := range paths {
		out = append(out, Change{Path: p, Mode: "100644"})
	}
	return out
}

func policy() Policy {
	p := DefaultPolicy()
	p.RequireGitHubCLARun = true
	p.LedgerTip = mainSHA
	p.Version = "1.0"
	p.Ledger = Ledger{4242: {ID: 4242, Login: "newbie", Kind: "individual", Version: "1.0"}}
	return p
}

func verify(t *testing.T, f *fake, p Policy) Report {
	t.Helper()
	return Verify(context.Background(), f, f, f, p, 7)
}

func TestAGoodPullRequestPasses(t *testing.T) {
	if r := verify(t, good(), policy()); !r.OK {
		t.Fatalf("a good pull request must pass: %v", r.Problems)
	}
}

// Every rule: one change to the good fixture must refuse the import, and the message must say why.
func TestEachRuleRefuses(t *testing.T) {
	cases := []struct {
		name   string
		change func(*fake, *Policy)
		want   string
	}{
		{"closed pull request", func(f *fake, _ *Policy) { f.pr.State = "closed" }, "not open"},
		{"merged pull request", func(f *fake, _ *Policy) { f.pr.Merged = true }, "not open"},
		{"draft", func(f *fake, _ *Policy) { f.pr.Draft = true }, "draft"},
		{"wrong base", func(f *fake, _ *Policy) { f.pr.BaseRef = "release" }, "base branch"},
		{"head moved since the API answered", func(f *fake, _ *Policy) { f.fetched = strings.Repeat("9", 40) }, "head"},
		{"unknown commit count", func(f *fake, _ *Policy) { f.pr.Commits = 0 }, "commit count"},
		{"commit list shorter than the count", func(f *fake, _ *Policy) { f.pr.Commits = 3 }, "commits"},
		{"repeated commit", func(f *fake, _ *Policy) { f.pr.Commits = 2; f.commits = append(f.commits, f.commits[0]) }, "repeat"},
		{"head not in the list", func(f *fake, _ *Policy) { f.commits[0].SHA = strings.Repeat("8", 40) }, "head commit"},
		{"too many commits", func(f *fake, p *Policy) { p.MaxCommits = 0 }, "more than"},
		{"commit by an unlinked account", func(f *fake, _ *Policy) { f.commits[0].AuthorID = 0; f.commits[0].AuthorLogin = "" }, "no GitHub account"},
		{"commit by another person without a CLA", func(f *fake, _ *Policy) { f.commits[0].AuthorID = 999; f.commits[0].AuthorLogin = "other" }, "other"},
		{"co-author trailer", func(f *fake, _ *Policy) {
			f.commits[0].Message = "fix\n\nCo-authored-by: X <x@example.org>\nSigned-off-by: N <n@example.org>"
		}, "Co-authored-by"},
		{"missing sign-off", func(f *fake, _ *Policy) { f.commits[0].Message = "fix: a thing" }, "Signed-off-by"},
		{"sign-off by another address", func(f *fake, _ *Policy) {
			f.commits[0].Message = "fix\n\nSigned-off-by: N <other@example.org>"
		}, "Signed-off-by"},
		{"first-time contributor without the sentence", func(f *fake, p *Policy) { f.comments = nil; p.Ledger = Ledger{} }, "CLA"},
		{"sentence posted by someone else", func(f *fake, p *Policy) { f.comments[0].Login = "someone-else"; p.Ledger = Ledger{} }, "CLA"},
		{"renamed login: same login, a different id, no sentence", func(f *fake, _ *Policy) {
			f.pr.AuthorID = 5555
			f.commits[0].AuthorID = 5555
			f.comments = nil
		}, "CLA"},
		{"a second author who is not in the ledger", func(f *fake, p *Policy) {
			f.pr.Commits = 2
			f.commits = append(f.commits, PRCommit{SHA: strings.Repeat("3", 40), AuthorLogin: "friend", AuthorID: 77, AuthorEmail: "f@example.org", Message: "x\n\nSigned-off-by: F <f@example.org>", Parents: 1})
			p.Ledger = Ledger{4242: p.Ledger[4242]}
		}, "someone other than"},
		{"old CLA version", func(_ *fake, p *Policy) {
			p.Version = "2.0"
			p.Ledger[4242] = LedgerEntry{ID: 4242, Login: "newbie", Kind: "individual", Version: "1.0"}
		}, "version"},
		{"ci run missing", func(f *fake, _ *Policy) { f.runs = f.runs[1:] }, "ci"},
		{"ci run for another commit", func(f *fake, _ *Policy) { f.runs[0].HeadSHA = strings.Repeat("7", 40) }, "ci"},
		{"ci run from another repository", func(f *fake, _ *Policy) { f.runs[0].HeadRepo = "evil/fork" }, "ci"},
		{"ci run still waiting for approval", func(f *fake, _ *Policy) { f.runs[0].Status = "completed"; f.runs[0].Conclusion = "action_required" }, "ci"},
		{"ci run failed", func(f *fake, _ *Policy) { f.runs[0].Conclusion = "failure" }, "ci"},
		{"ci run in progress", func(f *fake, _ *Policy) { f.runs[0].Status = "in_progress"; f.runs[0].Conclusion = "" }, "ci"},
		{"newest ci attempt failed", func(f *fake, _ *Policy) {
			f.runs = append(f.runs, Run{ID: 12, Path: ".github/workflows/ci.yml", Event: "pull_request", Status: "completed", Conclusion: "failure", HeadSHA: headSHA, HeadRepo: "someone/fork", HeadBranch: "my-branch", RunNumber: 3, RunAttempt: 2})
			f.jobs[12] = f.jobs[10]
		}, "ci"},
		{"a ci job missing", func(f *fake, _ *Policy) { f.jobs[10] = f.jobs[10][:1] }, "integration"},
		{"a ci job skipped", func(f *fake, _ *Policy) { f.jobs[10][1].Conclusion = "skipped" }, "integration"},
		{"an unexpected extra ci job", func(f *fake, _ *Policy) { f.jobs[10] = append(f.jobs[10], Job{Name: "extra", Conclusion: "success"}) }, "extra"},
		{"another workflow named ci", func(f *fake, _ *Policy) { f.runs[0].Path = ".github/workflows/other.yml" }, "ci"},
		{"cla run missing", func(f *fake, _ *Policy) { f.runs = f.runs[:1] }, "cla"},
		{"cla run failed", func(f *fake, _ *Policy) { f.runs[1].Conclusion = "failure" }, "cla"},
		{"workflow files changed", func(f *fake, _ *Policy) { f.changed = append(f.changed, files(".github/workflows/ci.yml")...) }, "outside"},
		{"Makefile changed", func(f *fake, _ *Policy) { f.changed = append(f.changed, files("Makefile")...) }, "outside"},
		{"hygiene tests changed", func(f *fake, _ *Policy) { f.changed = append(f.changed, files("internal/hygiene/hygiene_test.go")...) }, "outside"},
		{"go.mod changed", func(f *fake, _ *Policy) { f.changed = append(f.changed, files("go.mod")...) }, "outside"},
		{"cla lists changed", func(f *fake, _ *Policy) { f.changed = append(f.changed, files("cla/github/signatories.txt")...) }, "outside"},
		{"main moved on GitHub", func(f *fake, _ *Policy) { f.ghMain = strings.Repeat("6", 40) }, "main"},
		{"gitea and github main differ", func(f *fake, _ *Policy) { f.giteaMain = strings.Repeat("5", 40) }, "main"},
		{"head does not descend from main", func(f *fake, _ *Policy) { f.ancestor = false }, "descend"},

		// Deny by default: only product code areas are imported as they are; everything else is re-authored by the owner.
		{"GNUmakefile (GNU make reads it before Makefile)", func(f *fake, _ *Policy) { f.changed = files("GNUmakefile") }, "outside"},
		{"lower-case makefile", func(f *fake, _ *Policy) { f.changed = files("makefile") }, "outside"},
		{"root CODEOWNERS (Gitea reads it before .gitea/)", func(f *fake, _ *Policy) { f.changed = files("CODEOWNERS") }, "outside"},
		{"docs/CODEOWNERS", func(f *fake, _ *Policy) { f.changed = files("docs/CODEOWNERS") }, "outside"},
		{"upper-case .GitHub directory", func(f *fake, _ *Policy) { f.changed = files(".GitHub/workflows/x.yml") }, "outside"},
		{"go.work", func(f *fake, _ *Policy) { f.changed = files("go.work") }, "outside"},
		{"vendor directory", func(f *fake, _ *Policy) { f.changed = files("vendor/x/y.go") }, "outside"},
		{"Claude Code settings", func(f *fake, _ *Policy) { f.changed = files(".claude/settings.json") }, "outside"},
		{"CLAUDE.md", func(f *fake, _ *Policy) { f.changed = files("CLAUDE.md") }, "outside"},
		{"editor task that runs on open", func(f *fake, _ *Policy) { f.changed = files(".vscode/tasks.json") }, "outside"},
		{"git attributes deep in the tree", func(f *fake, _ *Policy) { f.changed = files("internal/render/.gitattributes") }, "outside"},
		{"a new root file", func(f *fake, _ *Policy) { f.changed = files("new-root-file.txt") }, "outside"},
		{"license enforcement", func(f *fake, _ *Policy) { f.changed = files("internal/license/license.go") }, "outside"},
		{"bill of materials", func(f *fake, _ *Policy) { f.changed = files("docs/bom/x.tsv") }, "outside"},
		{"upper-case hygiene directory", func(f *fake, _ *Policy) { f.changed = files("internal/Hygiene/x_test.go") }, "lower case"},
		{"the import tool itself", func(f *fake, _ *Policy) { f.changed = files("cmd/gh-import/main.go") }, "outside"},
		{"scripts directory", func(f *fake, _ *Policy) { f.changed = files("scripts/x.sh") }, "outside"},
		{"dockerignore", func(f *fake, _ *Policy) { f.changed = files(".dockerignore") }, "outside"},
		{"a nested go.mod", func(f *fake, _ *Policy) { f.changed = files("internal/render/go.mod") }, "outside"},
		{"a control character in a path", func(f *fake, _ *Policy) { f.changed = files("internal/render/x\n.go") }, "unusual"},
		{"a non-ASCII path", func(f *fake, _ *Policy) { f.changed = files("internal/render/\u00e9.go") }, "unusual"},
		{"a path with ..", func(f *fake, _ *Policy) { f.changed = files("internal/../Makefile") }, "unusual"},
		{"a symlink", func(f *fake, _ *Policy) { f.changed = []Change{{Path: "internal/render/x.go", Mode: "120000"}} }, "symlink"},
		{"a submodule", func(f *fake, _ *Policy) { f.changed = []Change{{Path: "internal/x", Mode: "160000"}} }, "symlink"},
		// the CI run must be this pull request's own
		{"ci run of another event", func(f *fake, _ *Policy) { f.runs[0].Event = "push" }, "ci"},
		{"ci run of another branch of the fork", func(f *fake, _ *Policy) { f.runs[0].HeadBranch = "other-branch" }, "ci"},
		{"another pull request has the same head", func(f *fake, _ *Policy) { f.pulls = []int{7, 8} }, "another pull request"},
		{"no pull request found for the head", func(f *fake, _ *Policy) { f.pulls = nil }, "another pull request"},
		{"a newer failing run with a higher run number", func(f *fake, _ *Policy) {
			f.runs = append(f.runs, Run{ID: 13, Path: ".github/workflows/ci.yml", Event: "pull_request", Status: "completed", Conclusion: "failure", HeadSHA: headSHA, HeadRepo: "someone/fork", HeadBranch: "my-branch", RunNumber: 4, RunAttempt: 1})
			f.jobs[13] = f.jobs[10]
		}, "ci"},
		{"a duplicated job name hides a failure", func(f *fake, _ *Policy) {
			f.jobs[10] = []Job{{Name: "go", Conclusion: "failure"}, {Name: "go", Conclusion: "success"}, {Name: "integration", Conclusion: "success"}}
		}, "twice"},
		{"cla run of another workflow file", func(f *fake, _ *Policy) { f.runs[1].Path = ".github/workflows/other.yml" }, "cla"},
		{"cla run of another event", func(f *fake, _ *Policy) { f.runs[1].Event = "pull_request" }, "cla"},
		// identity
		{"a commit by a second author, even one in the ledger", func(f *fake, p *Policy) {
			f.pr.Commits = 2
			f.commits = append(f.commits, PRCommit{SHA: strings.Repeat("3", 40), AuthorLogin: "friend", AuthorID: 77, AuthorEmail: "f@example.org", Message: "x\n\nSigned-off-by: F <f@example.org>", Parents: 1})
			p.Ledger[77] = LedgerEntry{ID: 77, Login: "friend", Kind: "individual", Version: "1.0"}
		}, "someone other than"},
		{"the pull request author has no id", func(f *fake, _ *Policy) { f.pr.AuthorID = 0; f.commits[0].AuthorID = 0 }, "no GitHub account"},
		{"a spaced Co-authored-by trailer", func(f *fake, _ *Policy) {
			f.commits[0].Message = "fix\n\n  Co-authored-by : X <x@example.org>\nSigned-off-by: N <n@example.org>"
		}, "co-author"},
		{"a Co-developed-by trailer", func(f *fake, _ *Policy) {
			f.commits[0].Message = "fix\n\nCo-developed-by: X <x@example.org>\nSigned-off-by: N <n@example.org>"
		}, "co-author"},
		// time of check
		{"the head moves while the checks run", func(f *fake, _ *Policy) {
			moved := f.pr
			moved.HeadSHA = strings.Repeat("c", 40)
			f.prAfter = &moved
		}, "changed"},
		{"the pull request is closed while the checks run", func(f *fake, _ *Policy) {
			moved := f.pr
			moved.State = "closed"
			f.prAfter = &moved
		}, "changed"},
		{"the head cannot be pinned", func(f *fake, _ *Policy) { f.err["pin"] = errors.New("boom") }, "pin"},

		// hidden in history: added by one commit, removed by a later one
		{"a denied file added and removed again", func(f *fake, _ *Policy) {
			f.pr.Commits = 2
			second := strings.Repeat("3", 40)
			f.commits = append([]PRCommit{{SHA: second, AuthorLogin: "newbie", AuthorID: 4242, AuthorEmail: "n@example.org", Message: "x\n\nSigned-off-by: N <n@example.org>", Parents: 1}}, f.commits...)
			f.perCommit = map[string][]Change{second: files(".claude/settings.json"), headSHA: files(".claude/settings.json")}
			f.changed = files("internal/render/kamailio.go")
		}, "outside"},
		// only known kinds of file, in normal mode, in the allowed places
		{"a .syso object under internal", func(f *fake, _ *Policy) { f.changed = files("internal/render/x.syso") }, "kind"},
		{"a C file", func(f *fake, _ *Policy) { f.changed = files("internal/render/x.c") }, "kind"},
		{"an assembly file", func(f *fake, _ *Policy) { f.changed = files("internal/render/x.s") }, "kind"},
		{"a shell script in docs", func(f *fake, _ *Policy) { f.changed = files("docs/x.sh") }, "kind"},
		{"a file without an extension", func(f *fake, _ *Policy) { f.changed = files("internal/render/x") }, "kind"},
		{"an executable file", func(f *fake, _ *Policy) { f.changed = []Change{{Path: "internal/render/x.go", Mode: "100755"}} }, "mode"},
		{"an empty mode", func(f *fake, _ *Policy) { f.changed = []Change{{Path: "internal/render/x.go", Mode: ""}} }, "mode"},
		{"a tree mode", func(f *fake, _ *Policy) { f.changed = []Change{{Path: "internal/render/x.go", Mode: "040000"}} }, "mode"},
		// case: the allow side is exact, directories are lower case, and nothing may collide with an existing path
		{"an upper-case Internal directory", func(f *fake, _ *Policy) { f.changed = files("Internal/render/x.go") }, "lower case"},
		{"an upper-case CMD directory", func(f *fake, _ *Policy) { f.changed = files("CMD/x/main.go") }, "lower case"},
		{"a lower-case readme", func(f *fake, _ *Policy) { f.changed = files("readme.md") }, "outside"},
		{"README.md.sh is not README.md", func(f *fake, _ *Policy) { f.changed = files("README.md.sh") }, "outside"},
		{"a mixed-case directory under internal", func(f *fake, _ *Policy) { f.changed = files("internal/Render/x.go") }, "lower case"},
		{"a file that collides with an existing one on a case-insensitive file system", func(f *fake, _ *Policy) {
			f.tree = []string{"internal/render/kamailio.go"}
			f.changed = files("internal/render/Kamailio.go")
		}, "collides"},
		// denied names and areas inside the allowed areas
		{"a gnumakefile under internal", func(f *fake, _ *Policy) { f.changed = files("internal/x/GNUmakefile") }, "outside"},
		{"a go.work under internal", func(f *fake, _ *Policy) { f.changed = files("internal/x/go.work") }, "outside"},
		{"the gate's own directory", func(f *fake, _ *Policy) { f.changed = files("internal/ghimport/x.go") }, "outside"},
		{"the pricing document", func(f *fake, _ *Policy) { f.changed = files("docs/PRICING.md") }, "outside"},
		{"another name for a price list", func(f *fake, _ *Policy) { f.changed = files("docs/prices.md") }, "outside"},
		{"a price list in a directory", func(f *fake, _ *Policy) { f.changed = files("docs/pricing/tiers.md") }, "outside"},
		{"a rate card by its price", func(f *fake, _ *Policy) { f.changed = files("docs/Price-List.md") }, "outside"},
		{"the mirror policy", func(f *fake, _ *Policy) { f.changed = files("docs/PUBLIC-MIRROR.md") }, "outside"},
		{"the licensing document", func(f *fake, _ *Policy) { f.changed = files("docs/LICENSING.md") }, "outside"},
		// the other review survivors
		{"exactly one pull request, but another one", func(f *fake, _ *Policy) { f.pulls = []int{8} }, "another pull request"},
		{"the final re-read fails", func(f *fake, _ *Policy) { f.errAfter = errors.New("boom") }, "again at the end"},
		{"a co-author trailer without hyphens", func(f *fake, _ *Policy) {
			f.commits[0].Message = "fix\n\nCoauthoredby: X <x@example.org>\nSigned-off-by: N <n@example.org>"
		}, "co-author"},
		{"the ledger was read from another main", func(_ *fake, p *Policy) { p.LedgerTip = strings.Repeat("a", 40) }, "ledger"},
	}
	for _, c := range cases {
		f, p := good(), policy()
		c.change(f, &p)
		r := verify(t, f, p)
		if r.OK {
			t.Errorf("%s: the import was allowed", c.name)
			continue
		}
		if !strings.Contains(strings.ToLower(strings.Join(r.Problems, "\n")), strings.ToLower(c.want)) {
			t.Errorf("%s: problems %q do not mention %q", c.name, r.Problems, c.want)
		}
	}
}

// A failing lookup is never a pass.
func TestEveryLookupFailureRefuses(t *testing.T) {
	for _, name := range []string{"pr", "commits", "comments", "runs", "jobs", "ghmain", "giteamain", "fetch", "changed", "ancestor", "pulls", "pin", "commitchanges", "tree"} {
		f := good()
		f.err[name] = errors.New("boom")
		if r := verify(t, f, policy()); r.OK {
			t.Errorf("a failure of %q was treated as a pass", name)
		}
	}
}

func TestTheGitHubClaRunCanBeSwitchedOffOnlyByPolicy(t *testing.T) {
	f, p := good(), policy()
	f.runs = f.runs[:1]
	p.RequireGitHubCLARun = false
	if r := verify(t, f, p); !r.OK {
		t.Fatalf("with the GitHub cla run not required, the local re-check alone decides: %v", r.Problems)
	}
}

func TestAnExistingClaRunForADifferentPullRequestDoesNotCount(t *testing.T) {
	f := good()
	f.runs[1].PullRequests = []int{8}
	if r := verify(t, f, policy()); r.OK {
		t.Error("a cla run that belongs to another pull request was accepted")
	}
}

func TestAFirstTimeContributorWithTheSentenceIsAcceptedAndRecorded(t *testing.T) {
	f, p := good(), policy()
	p.Ledger = Ledger{}
	r := verify(t, f, p)
	if !r.OK {
		t.Fatalf("a first-time contributor who posted the sentence must pass: %v", r.Problems)
	}
	if r.NewSignatory == nil || r.NewSignatory.ID != 4242 || r.NewSignatory.Version != "1.0" {
		t.Errorf("the new signatory must be reported for the ledger, got %+v", r.NewSignatory)
	}
}

func TestAReturningContributorIsNotRecordedAgain(t *testing.T) {
	f := good()
	f.comments = nil // already in the ledger at the current version
	r := verify(t, f, policy())
	if !r.OK || r.NewSignatory != nil {
		t.Errorf("returning contributor: ok=%t new=%+v problems=%v", r.OK, r.NewSignatory, r.Problems)
	}
}

func TestACorporateDesigneeIsAccepted(t *testing.T) {
	f, p := good(), policy()
	f.comments = nil // a designee of a corporate CLA does not post the individual sentence
	p.Ledger[4242] = LedgerEntry{ID: 4242, Login: "newbie", Kind: "corporate", Version: "1.0"}
	if r := verify(t, f, p); !r.OK {
		t.Fatalf("a corporate designee must pass: %v", r.Problems)
	}
}

func TestTheReportNeverEchoesUntrustedTextRaw(t *testing.T) {
	f := good()
	f.commits[0].Message = "x\n::error::pwned\x1b[31m"
	r := verify(t, f, policy())
	for _, p := range r.Problems {
		if strings.Contains(p, "\x1b") || strings.Contains(p, "::error::") {
			t.Errorf("a problem line carries raw untrusted text: %q", p)
		}
	}
}

func TestAllowedAreasPass(t *testing.T) {
	for _, p := range []string{"internal/render/kamailio.go", "docs/EMERGENCY.md", "test/smoke/x_test.go", "README.md", "cmd/osbc-render/main.go", "internal/config/config.go"} {
		f := good()
		f.changed = files(p)
		if r := verify(t, f, policy()); !r.OK {
			t.Errorf("%s must be importable: %v", p, r.Problems)
		}
	}
}

// The verdict carries exactly what was verified, so the import step can refuse anything else.
func TestTheReportCarriesWhatWasVerifiedAndPinsTheHead(t *testing.T) {
	f := good()
	f.changed = files("internal/render/kamailio.go", "internal/render/kamailio_test.go", "test/smoke/x_test.go", "docs/X.md")
	r := verify(t, f, policy())
	if !r.OK {
		t.Fatalf("%v", r.Problems)
	}
	if r.Head != headSHA || r.Base != mainSHA || r.CIRun.ID != 10 || r.CIRun.RunAttempt != 1 || len(r.Commits) != 1 || r.Commits[0] != headSHA || len(r.Files) != 4 {
		t.Errorf("the report is missing facts: %+v", r)
	}
	if len(r.Review) != 3 {
		t.Errorf("every Go file runs on go test (init, TestMain, cgo) and must be listed for the owner to read first, got %v", r.Review)
	}
	if len(f.pinned) != 1 || f.pinned[0] != "refs/gh-import/7/"+headSHA+" "+headSHA {
		t.Errorf("the verified head must be pinned under a private ref: %v", f.pinned)
	}
}

func TestACorporateDesigneeKeepsTheirKind(t *testing.T) {
	f, p := good(), policy()
	p.Ledger[4242] = LedgerEntry{ID: 4242, Login: "newbie", Kind: "corporate", Version: "0.9"}
	f.comments = []Comment{{Login: "newbie", Body: "I have read the CLA (corporate, version 1.0) and I agree."}}
	r := verify(t, f, p)
	if !r.OK || r.NewSignatory == nil || r.NewSignatory.Kind != "corporate" {
		t.Errorf("a designee re-accepting a newer version stays corporate: ok=%t new=%+v %v", r.OK, r.NewSignatory, r.Problems)
	}
}

func TestOnlyAnAllowedRepositoryIsAccepted(t *testing.T) {
	p := DefaultPolicy()
	for repo, want := range map[string]bool{"tftsr-llc/tftsr-osbc": true, "TFTSR-LLC/tftsr-osbc": true, "tftsr-IIc/tftsr-osbc": false, "tftsr-llc/other": false, "": false} {
		if got := p.RepoAllowed(repo); got != want {
			t.Errorf("RepoAllowed(%q) = %t, want %t", repo, got, want)
		}
	}
}

func TestTheGateAsksTheRightQuestions(t *testing.T) {
	f := good()
	if r := verify(t, f, policy()); !r.OK {
		t.Fatal(r.Problems)
	}
	if len(f.pullsArgs) != 1 || f.pullsArgs[0] != "someone/fork my-branch" {
		t.Errorf("PullsFromHead must be asked about this fork and branch, was %v", f.pullsArgs)
	}
}

func TestARefusalClearsEveryFactItCarries(t *testing.T) {
	f := good()
	f.ancestor = false
	r := verify(t, f, policy())
	if r.OK || r.Head != "" || r.Base != "" || len(r.Commits) != 0 || len(r.Files) != 0 || r.NewSignatory != nil || r.CIRun.ID != 0 {
		t.Errorf("a refused report must not carry facts that look verified: %+v", r)
	}
	if len(f.pinned) != 0 {
		t.Errorf("nothing may be pinned for a refused pull request: %v", f.pinned)
	}
}

func TestAnAllowedDocumentAndTestdataPass(t *testing.T) {
	for _, p := range []string{"docs/EMERGENCY.md", "docs/diagram.svg", "internal/render/testdata/golden.cfg", "internal/render/kamailio_test.go"} {
		f := good()
		f.changed = files(p)
		if r := verify(t, f, policy()); !r.OK {
			t.Errorf("%s must be importable: %v", p, r.Problems)
		}
	}
}

func TestAnExistingFileEditedInPlaceIsNotACollision(t *testing.T) {
	f := good()
	f.tree = []string{"internal/render/kamailio.go"}
	f.changed = files("internal/render/kamailio.go")
	if r := verify(t, f, policy()); !r.OK {
		t.Errorf("editing a file under its own name is fine: %v", r.Problems)
	}
}
