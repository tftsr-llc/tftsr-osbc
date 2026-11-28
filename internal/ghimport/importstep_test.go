// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeStaging struct {
	branches map[string]string
	pulls    map[string]int // open pull requests by head branch
	created  []struct{ Title, Body, Head, Base string }
	updated  []struct {
		N           int
		Title, Body string
	}
	err map[string]error
}

func (s *fakeStaging) BranchSHA(_ context.Context, b string) (string, bool, error) {
	sha, ok := s.branches[b]
	return sha, ok, s.err["branch"]
}
func (s *fakeStaging) FindOpenPull(_ context.Context, head string) (int, bool, error) {
	n, ok := s.pulls[head]
	return n, ok, s.err["find"]
}
func (s *fakeStaging) Check(context.Context) error { return s.err["check"] }
func (s *fakeStaging) CreatePull(_ context.Context, title, body, head, base string) (string, error) {
	s.created = append(s.created, struct{ Title, Body, Head, Base string }{title, body, head, base})
	return "https://staging.example/pulls/1", s.err["create"]
}
func (s *fakeStaging) UpdatePull(_ context.Context, n int, title, body string) (string, error) {
	s.updated = append(s.updated, struct {
		N           int
		Title, Body string
	}{n, title, body})
	return "https://staging.example/pulls/9", s.err["update"]
}

type fakePush struct {
	calls []string
	err   error
}

func (p *fakePush) Push(_ context.Context, lease string, refspecs ...string) error {
	p.calls = append(p.calls, lease+" | "+strings.Join(refspecs, " "))
	return p.err
}

func okReport() Report {
	return Report{OK: true, Head: headSHA, Base: mainSHA, Title: "fix: a thing", AuthorLogin: "newbie",
		CIRun: Run{ID: 10, RunAttempt: 1}, Commits: []string{headSHA}, Files: []string{"internal/x.go"}, Review: []string{"internal/x_test.go"}}
}

func params() ImportParams {
	return ImportParams{PR: 7, SHA: headSHA, StagingBranchPrefix: "gh-pr-", StagingRepo: "sarman/tftsr-osbc-import", PrimaryRepo: "sarman/tftsr-osbc", GitHubRepo: "tftsr-llc/tftsr-osbc"}
}

func setup() (*fakeStaging, *fakePush, *fake) {
	return &fakeStaging{branches: map[string]string{"main": mainSHA}, pulls: map[string]int{}, err: map[string]error{}}, &fakePush{}, good()
}

func run(t *testing.T, rep Report, st *fakeStaging, pu *fakePush, g *fake, prm ImportParams) (ImportResult, error) {
	t.Helper()
	return Import(context.Background(), func(context.Context) Report { return rep }, g, st, pu, prm)
}

func TestAnImportPushesThePinnedCommitAndOpensTheStagingPullRequest(t *testing.T) {
	st, pu, g := setup()
	res, err := run(t, okReport(), st, pu, g, params())
	if err != nil {
		t.Fatal(err)
	}
	if res.URL == "" || len(st.created) != 1 || st.created[0].Head != "gh-pr-7" || st.created[0].Base != "main" {
		t.Fatalf("pull request: %+v %+v", res, st.created)
	}
	// staging main already equals main: nothing to sync; only the pinned commit is pushed, from the private ref, to the fixed branch name
	if len(pu.calls) != 1 || !strings.Contains(pu.calls[0], "refs/gh-import/7/"+headSHA+":refs/heads/gh-pr-7") {
		t.Errorf("pushes: %v", pu.calls)
	}
	if strings.Contains(pu.calls[0], "+") {
		t.Errorf("a plus in a refspec forces unconditionally and overrides a lease: %v", pu.calls)
	}
}

func TestStagingMainIsFastForwardedWhenBehind(t *testing.T) {
	st, pu, g := setup()
	st.branches["main"] = strings.Repeat("4", 40)
	g.ancestor = true // the old staging main is an ancestor of main
	if _, err := run(t, okReport(), st, pu, g, params()); err != nil {
		t.Fatal(err)
	}
	if len(pu.calls) != 2 || !strings.Contains(pu.calls[0], mainSHA+":refs/heads/main") || strings.Contains(pu.calls[0], "+") {
		t.Errorf("staging main must be fast-forwarded without force: %v", pu.calls)
	}
}

func TestAnEmptyStagingRepositoryGetsMain(t *testing.T) {
	st, pu, g := setup()
	st.branches = map[string]string{}
	if _, err := run(t, okReport(), st, pu, g, params()); err != nil {
		t.Fatal(err)
	}
	if len(pu.calls) != 2 || !strings.Contains(pu.calls[0], mainSHA+":refs/heads/main") {
		t.Errorf("%v", pu.calls)
	}
}

func TestAnExistingBranchIsReplacedOnlyUnderALeaseAndItsPullRequestUpdated(t *testing.T) {
	st, pu, g := setup()
	old := strings.Repeat("5", 40)
	st.branches["gh-pr-7"] = old
	st.pulls["gh-pr-7"] = 3
	if _, err := run(t, okReport(), st, pu, g, params()); err != nil {
		t.Fatal(err)
	}
	if len(st.created) != 0 || len(st.updated) != 1 || st.updated[0].N != 3 {
		t.Errorf("an open pull request is updated, not duplicated: %+v %+v", st.created, st.updated)
	}
	if !strings.HasPrefix(pu.calls[0], "refs/heads/gh-pr-7:"+old) || strings.Contains(pu.calls[0], "+") || !strings.Contains(pu.calls[0], "refs/gh-import/7/"+headSHA+":refs/heads/gh-pr-7") {
		t.Errorf("replacing a branch needs a lease on the old value: %v", pu.calls)
	}
}

func TestRefusalsHappenBeforeAnythingIsWritten(t *testing.T) {
	cases := map[string]func(*Report, *fakeStaging, *fake, *ImportParams){
		"the gate refuses": func(r *Report, _ *fakeStaging, _ *fake, _ *ImportParams) {
			r.OK = false
			r.Problems = []string{"ci job integration did not run"}
		},
		"the confirmed sha differs":      func(_ *Report, _ *fakeStaging, _ *fake, p *ImportParams) { p.SHA = strings.Repeat("9", 40) },
		"the confirmed sha is malformed": func(_ *Report, _ *fakeStaging, _ *fake, p *ImportParams) { p.SHA = "main" },
		"staging main has diverged": func(_ *Report, s *fakeStaging, g *fake, _ *ImportParams) {
			s.branches["main"] = strings.Repeat("4", 40)
			g.ancestor = false
		},
		"staging lookup fails":          func(_ *Report, s *fakeStaging, _ *fake, _ *ImportParams) { s.err["branch"] = errors.New("boom") },
		"the pull request lookup fails": func(_ *Report, s *fakeStaging, _ *fake, _ *ImportParams) { s.err["find"] = errors.New("boom") },
		"a bad branch prefix":           func(_ *Report, _ *fakeStaging, _ *fake, p *ImportParams) { p.StagingBranchPrefix = "../" },
		"a bad pull request number":     func(_ *Report, _ *fakeStaging, _ *fake, p *ImportParams) { p.PR = 0 },
	}
	for name, change := range cases {
		st, pu, g := setup()
		rep, prm := okReport(), params()
		change(&rep, st, g, &prm)
		if _, err := run(t, rep, st, pu, g, prm); err == nil {
			t.Errorf("%s: the import went ahead", name)
		}
		if len(pu.calls) != 0 || len(st.created) != 0 || len(st.updated) != 0 {
			t.Errorf("%s: something was written before the refusal: pushes %v", name, pu.calls)
		}
	}
}

func TestAFailedPushStopsBeforeThePullRequest(t *testing.T) {
	st, pu, g := setup()
	pu.err = errors.New("rejected")
	if _, err := run(t, okReport(), st, pu, g, params()); err == nil || len(st.created) != 0 {
		t.Errorf("err=%v created=%d", err, len(st.created))
	}
}

// What the contributor wrote is shown only inside a code fence, and the title is reduced to safe characters.
func TestContributorTextCannotMentionPeopleOrLoadImages(t *testing.T) {
	st, pu, g := setup()
	rep := okReport()
	rep.Title = "fix @alice #12 ![x](https://evil.example/p.png) <script>x</script> \x1b[31m `````"
	rep.AuthorLogin = "newbie"
	if _, err := run(t, rep, st, pu, g, params()); err != nil {
		t.Fatal(err)
	}
	c := st.created[0]
	for _, bad := range []string{"@alice", "#12", "![x]", "<script>", "\x1b", "evil.example"} {
		if strings.Contains(c.Title, bad) {
			t.Errorf("the title carries %q: %q", bad, c.Title)
		}
	}
	if len(c.Title) > 120 || strings.ContainsAny(c.Title, "\r\n") {
		t.Errorf("title: %q", c.Title)
	}
	// in the body, everything the contributor wrote must sit inside a code fence
	if !onlyInsideFences(c.Body, "@alice", "#12", "![x]", "<script>", "evil.example") {
		t.Errorf("the contributor's text appears outside a code fence: %q", c.Body)
	}
	for _, must := range []string{"https://github.com/tftsr-llc/tftsr-osbc/pull/7", headSHA, "internal/x.go", "internal/x_test.go"} {
		if !strings.Contains(c.Body, must) {
			t.Errorf("the body lacks %q", must)
		}
	}
}

func TestTheBodyNamesTheNewSignatoryLine(t *testing.T) {
	st, pu, g := setup()
	rep := okReport()
	rep.NewSignatory = &LedgerEntry{ID: 4242, Login: "newbie", Kind: "individual", Version: "1.0"}
	if _, err := run(t, rep, st, pu, g, params()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st.created[0].Body, "4242 newbie individual 1.0") {
		t.Errorf("the owner must see the ledger line to record: %q", st.created[0].Body)
	}
}

// onlyInsideFences reports whether every occurrence of the needles lies inside a fenced code block (a fence is a line of three or more
// backticks, closed by a line of at least as many).
func onlyInsideFences(body string, needles ...string) bool {
	open := 0
	for _, line := range strings.Split(body, "\n") {
		trim := strings.TrimSpace(line)
		if n := len(trim) - len(strings.TrimLeft(trim, "`")); n >= 3 && strings.Trim(trim, "`") == "" {
			switch {
			case open == 0:
				open = n
			case n >= open:
				open = 0
			}
			continue
		}
		if open == 0 {
			for _, nd := range needles {
				if strings.Contains(line, nd) {
					return false
				}
			}
		}
	}
	return true
}

func TestTheFenceHelperItselfWorks(t *testing.T) {
	if onlyInsideFences("a @x\n```\nb\n```", "@x") {
		t.Error("text outside a fence went unnoticed")
	}
	if !onlyInsideFences("```\n@x\n```\nfine", "@x") || !onlyInsideFences("``````\n@x ````` y\n``````", "@x") {
		t.Error("text inside a fence was flagged")
	}
}
