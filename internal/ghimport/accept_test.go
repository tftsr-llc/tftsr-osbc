// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakePrimary struct {
	contains bool
	files    map[string]string
	log      *[]string
	err      map[string]error
	recorded map[string]string
	pulls    int
}

func (p *fakePrimary) note(s string) { *p.log = append(*p.log, s) }
func (p *fakePrimary) Contains(context.Context, string) (bool, error) {
	return p.contains, p.err["contains"]
}
func (p *fakePrimary) ReadFile(_ context.Context, _ string, path string) (string, error) {
	return p.files[path], p.err["read"]
}
func (p *fakePrimary) Push(_ context.Context, sha string) error {
	p.note("push " + sha)
	return p.err["push"]
}
func (p *fakePrimary) RecordBranch(_ context.Context, base, branch string, files map[string]string, message string) error {
	p.note("record " + branch + " on " + base)
	p.recorded = files
	return p.err["record"]
}
func (p *fakePrimary) CreatePull(_ context.Context, head, title, body string) (string, error) {
	p.note("pull " + head)
	p.pulls++
	return "https://primary.example/pulls/5", p.err["pull"]
}

type fakeGH struct {
	headSHA  string
	open     bool
	comments []string
	log      *[]string
	err      map[string]error
}

func (g *fakeGH) PullState(context.Context, int) (PullState, error) {
	return PullState{SHA: g.headSHA, Open: g.open, AuthorLogin: "newbie"}, g.err["head"]
}
func (g *fakeGH) CloseWithComment(_ context.Context, n int, c string) error {
	*g.log = append(*g.log, "close github")
	g.comments = append(g.comments, c)
	return g.err["close"]
}

type acceptKit struct {
	log     []string
	primary *fakePrimary
	gh      *fakeGH
	st      *fakeStaging
	git     *fake
	rep     Report
	prm     AcceptParams
	closed  []int
}

func newAccept() *acceptKit {
	k := &acceptKit{}
	k.primary = &fakePrimary{log: &k.log, err: map[string]error{}, files: map[string]string{
		"cla/github/ledger.txt": "# ledger\n", "CONTRIBUTORS.md": contributorsFile}}
	k.gh = &fakeGH{headSHA: headSHA, open: true, log: &k.log, err: map[string]error{}}
	k.st = &fakeStaging{branches: map[string]string{"main": mainSHA, "gh-pr-7": headSHA}, pulls: map[string]int{"gh-pr-7": 3}, err: map[string]error{}}
	k.git = good()
	k.rep = okReport()
	k.rep.NewSignatory = &LedgerEntry{ID: 4242, Login: "newbie", Kind: "individual", Version: "1.0"}
	k.prm = AcceptParams{PR: 7, SHA: headSHA, StagingBranchPrefix: "gh-pr-", GitHubRepo: "tftsr-llc/tftsr-osbc", Now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	return k
}

type closingStaging struct {
	*fakeStaging
	closed *[]int
	log    *[]string
}

func (c closingStaging) ClosePull(_ context.Context, n int) error {
	*c.closed = append(*c.closed, n)
	*c.log = append(*c.log, "close staging")
	return nil
}

func (k *acceptKit) run(t *testing.T) (AcceptResult, error) {
	t.Helper()
	st := closingStaging{k.st, &k.closed, &k.log}
	return Accept(context.Background(), func(context.Context) Report { return k.rep }, st, k.primary, k.gh, k.prm)
}

func TestAcceptPushesRecordsAndClosesInThatOrder(t *testing.T) {
	k := newAccept()
	res, err := k.run(t)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"push " + headSHA, "record record-contributor-7 on " + headSHA, "pull record-contributor-7", "close github", "close staging"}
	if strings.Join(k.log, "|") != strings.Join(want, "|") {
		t.Errorf("order: %v, want %v", k.log, want)
	}
	if len(k.closed) != 1 || k.closed[0] != 3 {
		t.Errorf("the staging pull request is closed: %v", k.closed)
	}
	if res.RecordPull == "" || res.Head != headSHA {
		t.Errorf("%+v", res)
	}
	led, ok := k.primary.recorded["cla/github/ledger.txt"]
	if !ok || !strings.Contains(led, "4242 newbie individual 1.0 2026-11-28 https://github.com/tftsr-llc/tftsr-osbc/pull/7") {
		t.Errorf("the ledger line: %q", led)
	}
	if c := k.primary.recorded["CONTRIBUTORS.md"]; !strings.Contains(c, "[@newbie](https://github.com/newbie): first contribution 2026-11") {
		t.Errorf("the contributors entry: %q", c)
	}
	c := k.gh.comments[0]
	for _, must := range []string{"@newbie", "accepted and merged", headSHA[:12]} {
		if !strings.Contains(c, must) {
			t.Errorf("the GitHub comment lacks %q: %q", must, c)
		}
	}
	for _, bad := range []string{"primary.example", "gogs", "staging"} {
		if strings.Contains(strings.ToLower(c), bad) {
			t.Errorf("the public comment must not mention internal places (%q): %q", bad, c)
		}
	}
}

func TestAReturningContributorNeedsNoRecordPullRequest(t *testing.T) {
	k := newAccept()
	k.rep.NewSignatory = nil
	k.primary.files["CONTRIBUTORS.md"] = strings.Replace(contributorsFile, contribNone, "- [@newbie](https://github.com/newbie): first contribution 2026-01", 1)
	if _, err := k.run(t); err != nil {
		t.Fatal(err)
	}
	for _, l := range k.log {
		if strings.HasPrefix(l, "record") || strings.HasPrefix(l, "pull") {
			t.Errorf("nothing to record, yet: %v", k.log)
		}
	}
}

func TestEveryRefusalHappensBeforeAnythingIsWritten(t *testing.T) {
	cases := map[string]func(*acceptKit){
		"the gate refuses":                 func(k *acceptKit) { k.rep.OK = false; k.rep.Problems = []string{"ci did not run"} },
		"the confirmed sha differs":        func(k *acceptKit) { k.prm.SHA = strings.Repeat("9", 40) },
		"the confirmed sha is malformed":   func(k *acceptKit) { k.prm.SHA = "main" },
		"the staging branch differs":       func(k *acceptKit) { k.st.branches["gh-pr-7"] = strings.Repeat("5", 40) },
		"the staging branch is missing":    func(k *acceptKit) { delete(k.st.branches, "gh-pr-7") },
		"there is no staging pull request": func(k *acceptKit) { delete(k.st.pulls, "gh-pr-7") },
		"the staging lookup fails":         func(k *acceptKit) { k.st.err["branch"] = errors.New("boom") },
		"the staging check fails":          func(k *acceptKit) { k.st.err["check"] = errors.New("boom") },
		"the github pull request moved":    func(k *acceptKit) { k.gh.headSHA = strings.Repeat("8", 40) },
		"the github pull request closed":   func(k *acceptKit) { k.gh.open = false },
		"the github lookup fails":          func(k *acceptKit) { k.gh.err["head"] = errors.New("boom") },
		"the ledger cannot be read":        func(k *acceptKit) { k.primary.err["read"] = errors.New("boom") },
		"the ledger does not parse":        func(k *acceptKit) { k.primary.files["cla/github/ledger.txt"] = "garbage\n" },
		"the contributors file has no markers": func(k *acceptKit) {
			k.primary.files["CONTRIBUTORS.md"] = "# no markers\n"
		},
		"a bad number": func(k *acceptKit) { k.prm.PR = 0 },
	}
	for name, change := range cases {
		k := newAccept()
		change(k)
		if _, err := k.run(t); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(k.log) != 0 {
			t.Errorf("%s: something was written before the refusal: %v", name, k.log)
		}
	}
}

func TestAFailedPushStopsEverything(t *testing.T) {
	k := newAccept()
	k.primary.err["push"] = errors.New("rejected: not a fast-forward")
	if _, err := k.run(t); err == nil {
		t.Fatal("a failed push must be an error")
	}
	for _, l := range k.log {
		if l != "push "+headSHA {
			t.Errorf("after a failed push nothing else may happen: %v", k.log)
		}
	}
}

// After the push (which cannot be undone) the remaining steps are all tried, and what failed is reported.
func TestAfterThePushEveryRemainingStepIsTriedAndFailuresAreReported(t *testing.T) {
	k := newAccept()
	k.primary.err["record"] = errors.New("branch push rejected")
	_, err := k.run(t)
	if err == nil || !strings.Contains(err.Error(), "record") {
		t.Fatalf("the failure must be reported: %v", err)
	}
	joined := strings.Join(k.log, "|")
	if !strings.Contains(joined, "close github") || !strings.Contains(joined, "close staging") {
		t.Errorf("the other steps must still run: %v", k.log)
	}
}

// Run again after a partial failure: the commit is already in the primary, so only the closing steps remain, and the gate (which needs
// GitHub's main to equal the primary's) is not asked again.
func TestRerunningAfterThePushOnlyFinishesTheClosingSteps(t *testing.T) {
	k := newAccept()
	k.primary.contains = true
	k.rep.OK = false // the gate would refuse now: GitHub's main is behind until the mirror runs
	k.rep.Problems = []string{"main differs between GitHub and the primary"}
	k.rep.NewSignatory = nil
	if _, err := k.run(t); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(k.log, "|"), "push") {
		t.Errorf("the commit must not be pushed again: %v", k.log)
	}
	if !strings.Contains(strings.Join(k.log, "|"), "close github") {
		t.Errorf("the GitHub pull request must still be closed: %v", k.log)
	}
}

func TestRerunningNeverClosesAPullRequestThatIsNotTheMergedOne(t *testing.T) {
	k := newAccept()
	k.primary.contains = true
	k.gh.headSHA = strings.Repeat("8", 40) // the pull request has a different head than the commit that was merged
	if _, err := k.run(t); err == nil || len(k.log) != 0 {
		t.Errorf("only the pull request whose head is the merged commit may be closed as accepted: %v %v", err, k.log)
	}
}

type rejectKit struct {
	log []string
	gh  *fakeGH
	st  *fakeStaging
	n   []int
}

func TestRejectClosesBothPullRequestsWithAnHonestComment(t *testing.T) {
	k := &rejectKit{}
	k.gh = &fakeGH{headSHA: headSHA, open: true, log: &k.log, err: map[string]error{}}
	k.st = &fakeStaging{pulls: map[string]int{"gh-pr-7": 3}, branches: map[string]string{}, err: map[string]error{}}
	st := closingStaging{k.st, &k.n, &k.log}
	err := Reject(context.Background(), st, k.gh, RejectParams{PR: 7, StagingBranchPrefix: "gh-pr-", Reason: "This duplicates the work in #12.\nPlease rebase.\x1b[31m"})
	if err != nil {
		t.Fatal(err)
	}
	if len(k.gh.comments) != 1 || !strings.Contains(k.gh.comments[0], "will not be merged") || !strings.Contains(k.gh.comments[0], "duplicates the work") {
		t.Errorf("%v", k.gh.comments)
	}
	if strings.Contains(k.gh.comments[0], "\x1b") {
		t.Errorf("control characters must be stripped: %q", k.gh.comments[0])
	}
	if len(k.n) != 1 || k.n[0] != 3 {
		t.Errorf("the staging pull request is closed too: %v", k.n)
	}
}

func TestRejectNeedsAReasonAndAnOpenPullRequest(t *testing.T) {
	gh := &fakeGH{open: false, log: new([]string), err: map[string]error{}}
	st := closingStaging{&fakeStaging{pulls: map[string]int{}, branches: map[string]string{}, err: map[string]error{}}, new([]int), new([]string)}
	if err := Reject(context.Background(), st, gh, RejectParams{PR: 7, StagingBranchPrefix: "gh-pr-", Reason: "no"}); err == nil {
		t.Error("a pull request that is not open cannot be rejected")
	}
	gh.open = true
	if err := Reject(context.Background(), st, gh, RejectParams{PR: 7, StagingBranchPrefix: "gh-pr-", Reason: "   "}); err == nil {
		t.Error("a rejection without a reason was accepted: the contributor is owed one")
	}
	if len(gh.comments) != 0 {
		t.Errorf("nothing may be written: %v", gh.comments)
	}
}
