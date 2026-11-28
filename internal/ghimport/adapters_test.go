// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestClosePullSendsAPatchWithTheStateClosed(t *testing.T) {
	var method, path string
	var body map[string]string
	api, _ := giteaServer(t, func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		_, _ = io.WriteString(w, `{"number":3}`)
	})
	if err := api.ClosePull(context.Background(), 3); err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPatch || !strings.HasSuffix(path, "/pulls/3") || body["state"] != "closed" {
		t.Errorf("%s %s %v", method, path, body)
	}
	if err := api.ClosePull(context.Background(), 0); err == nil {
		t.Error("pull request 0 was accepted")
	}
}

func TestGitHubPullStateAndClose(t *testing.T) {
	var calls [][]string
	run := func(_ context.Context, args ...string) ([]byte, error) {
		calls = append(calls, args)
		if len(args) > 1 && args[1] == "pr" {
			return []byte(""), nil
		}
		return []byte(`{"state":"open","merged":false,"head":{"sha":"` + headSHA + `"},"user":{"login":"newbie","id":4242}}`), nil
	}
	c := &GitHubCLI{Repo: "tftsr-llc/tftsr-osbc", Run: run}
	st, err := c.PullState(context.Background(), 7)
	if err != nil || !st.Open || st.SHA != headSHA || st.AuthorLogin != "newbie" {
		t.Fatalf("%+v %v", st, err)
	}
	calls = nil
	if err := c.CloseWithComment(context.Background(), 7, "thank you"); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 {
		t.Fatalf("%v", calls)
	}
	joined := strings.Join(calls[0], " ")
	for _, want := range []string{"--hostname github.com", "pr close 7", "--repo github.com/tftsr-llc/tftsr-osbc", "--comment thank you"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the gh command lacks %q: %s", want, joined)
		}
	}
	for _, bad := range []*GitHubCLI{{Repo: "a;b", Run: run}, {Repo: "", Run: run}} {
		if err := bad.CloseWithComment(context.Background(), 7, "x"); err == nil {
			t.Errorf("repo %q was accepted", bad.Repo)
		}
	}
	if err := c.CloseWithComment(context.Background(), 0, "x"); err == nil {
		t.Error("pull request 0 was accepted")
	}
	if err := c.CloseWithComment(context.Background(), 7, "   "); err == nil {
		t.Error("an empty comment was accepted: the contributor is owed an explanation")
	}
}

func TestAClosedOrMergedPullRequestIsNotOpen(t *testing.T) {
	for _, body := range []string{`{"state":"closed","merged":false,"head":{"sha":"` + headSHA + `"},"user":{"login":"n","id":1}}`, `{"state":"open","merged":true,"head":{"sha":"` + headSHA + `"},"user":{"login":"n","id":1}}`} {
		c := &GitHubCLI{Repo: "o/r", Run: func(context.Context, ...string) ([]byte, error) { return []byte(body), nil }}
		if st, err := c.PullState(context.Background(), 7); err != nil || st.Open {
			t.Errorf("%s: %+v %v", body, st, err)
		}
	}
}

// ---- the primary repository, with the owner's own git login: exercised against real local repositories

func primaryFixture(t *testing.T) (work, remote, first, second string) {
	t.Helper()
	remote = bare(t)
	work = t.TempDir()
	git(t, work, "init", "-q", "-b", "main")
	git(t, work, "remote", "add", "origin", remote)
	// The tool's own git commands (RecordBranch makes a commit) use the clone's configuration, as the owner's tool does: a CI container has no global identity.
	git(t, work, "config", "user.name", "Test Owner")
	git(t, work, "config", "user.email", "owner@example.org")
	write(t, work, "cla/github/ledger.txt", "# ledger\n")
	write(t, work, "CONTRIBUTORS.md", "# c\n")
	git(t, work, "add", "-A")
	git(t, work, "commit", "-q", "-m", "one")
	first = git(t, work, "rev-parse", "HEAD")
	git(t, work, "push", "-q", "origin", "main")
	write(t, work, "internal/x.go", "package x")
	git(t, work, "add", "-A")
	git(t, work, "commit", "-q", "-m", "two")
	second = git(t, work, "rev-parse", "HEAD")
	return
}

func TestOwnerGitPushesAFastForwardAndRecognisesWhatIsInMain(t *testing.T) {
	work, remote, first, second := primaryFixture(t)
	o := &OwnerGit{Dir: work, Remote: "origin"}
	ctx := context.Background()
	if in, err := o.Contains(ctx, second); err != nil || in {
		t.Fatalf("the second commit is not in the primary's main yet: %v %v", in, err)
	}
	if in, err := o.Contains(ctx, first); err != nil || !in {
		t.Fatalf("the first commit is in main: %v %v", in, err)
	}
	if err := o.Push(ctx, second); err != nil {
		t.Fatal(err)
	}
	if got := git(t, remote, "rev-parse", "main"); got != second {
		t.Errorf("main is %s", got)
	}
	if in, err := o.Contains(ctx, second); err != nil || !in {
		t.Errorf("after the push it is: %v %v", in, err)
	}
	// a commit that is not a descendant of main cannot be pushed (no force)
	git(t, work, "checkout", "-q", "--orphan", "other")
	write(t, work, "o.txt", "o")
	git(t, work, "add", "-A")
	git(t, work, "commit", "-q", "-m", "unrelated")
	other := git(t, work, "rev-parse", "HEAD")
	if err := o.Push(ctx, other); err == nil {
		t.Error("an unrelated commit was pushed over main")
	}
	if err := o.Push(ctx, "main"); err == nil {
		t.Error("a branch name instead of a commit id was accepted")
	}
}

func TestOwnerGitReadsFilesAndRecordsOnABranchOnTopOfTheCommit(t *testing.T) {
	work, remote, _, second := primaryFixture(t)
	o := &OwnerGit{Dir: work, Remote: "origin"}
	ctx := context.Background()
	got, err := o.ReadFile(ctx, second, "cla/github/ledger.txt")
	if err != nil || got != "# ledger\n" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := o.ReadFile(ctx, second, "../etc/passwd"); err == nil {
		t.Error("a path outside the two it may touch was accepted")
	}
	files := map[string]string{"cla/github/ledger.txt": "# ledger\n4242 newbie individual 1.0 2026-11-28 -\n", "CONTRIBUTORS.md": "# c\n- [@newbie](https://github.com/newbie)\n"}
	if err := o.RecordBranch(ctx, second, "record-contributor-7", files, "docs: record"); err != nil {
		t.Fatal(err)
	}
	tip := git(t, remote, "rev-parse", "refs/heads/record-contributor-7")
	if parent := git(t, remote, "rev-parse", tip+"^"); parent != second {
		t.Errorf("the record commit sits on top of the commit: parent %s", parent)
	}
	if got := git(t, remote, "show", tip+":cla/github/ledger.txt"); !strings.Contains(got, "4242 newbie") {
		t.Errorf("%q", got)
	}
	if got := git(t, remote, "show", tip+":internal/x.go"); got != "package x" {
		t.Errorf("the rest of the tree is the commit's: %q", got)
	}
	// the working tree and the index of the clone are untouched
	if st := git(t, work, "status", "--porcelain"); st != "" {
		t.Errorf("the owner's clone must stay clean: %q", st)
	}
	for _, bad := range []map[string]string{{"Makefile": "x"}, {"../x": "x"}, {".github/workflows/ci.yml": "x"}} {
		if err := o.RecordBranch(ctx, second, "record-contributor-8", bad, "m"); err == nil {
			t.Errorf("files %v were accepted: only the ledger and CONTRIBUTORS.md may be recorded", bad)
		}
	}
	if err := o.RecordBranch(ctx, second, "main", files, "m"); err == nil {
		t.Error("a branch name that is not record-contributor-N was accepted")
	}
	if err := o.RecordBranch(ctx, second, "record-contributor-7", files, "m"); err == nil {
		t.Error("an existing record branch was overwritten")
	}
}

func TestOwnerGitCreatesThePullRequestWithTea(t *testing.T) {
	var gotArgs []string
	o := &OwnerGit{Dir: t.TempDir(), Remote: "origin", Tea: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		gotArgs = args
		return []byte("\x1b[32mhttps://gitea.example/sarman/tftsr-osbc/pulls/21\x1b[0m\n"), nil
	}}
	url, err := o.CreatePull(context.Background(), "record-contributor-7", "docs: record newbie", "body")
	if err != nil || url != "https://gitea.example/sarman/tftsr-osbc/pulls/21" {
		t.Fatalf("%q %v", url, err)
	}
	joined := strings.Join(gotArgs, " ")
	for _, want := range []string{"pulls create", "--head record-contributor-7", "--base main", "--title docs: record newbie"} {
		if !strings.Contains(joined, want) {
			t.Errorf("tea was called without %q: %s", want, joined)
		}
	}
	if _, err := o.CreatePull(context.Background(), "main", "t", "b"); err == nil {
		t.Error("a head that is not a record branch was accepted")
	}
	bad := &OwnerGit{Dir: t.TempDir(), Remote: "origin", Tea: func(context.Context, string, ...string) ([]byte, error) { return []byte("nothing useful"), nil }}
	if _, err := bad.CreatePull(context.Background(), "record-contributor-7", "t", "b"); err == nil {
		t.Error("an answer without a pull request address was accepted")
	}
	failing := &OwnerGit{Dir: t.TempDir(), Remote: "origin", Tea: func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("boom") }}
	if _, err := failing.CreatePull(context.Background(), "record-contributor-7", "t", "b"); err == nil {
		t.Error("a tea failure was ignored")
	}
}
