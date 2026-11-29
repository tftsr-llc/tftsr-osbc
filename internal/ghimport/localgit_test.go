// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", dir, "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "user.name=T", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false"}, args...)...) //nolint:gosec // test helper, constant arguments
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A repository with main, a pull request branch that descends from it, and one that does not.
func fixture(t *testing.T) (dir, mainSHA, prSHA, strayPR string) {
	t.Helper()
	dir = t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	write(t, dir, "a.txt", "1")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "one")
	mainSHA = git(t, dir, "rev-parse", "HEAD")
	git(t, dir, "checkout", "-q", "-b", "pr")
	write(t, dir, "internal/x.go", "package x")
	write(t, dir, ".github/workflows/ci.yml", "x")
	git(t, dir, "mv", "a.txt", "b.txt")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "two")
	prSHA = git(t, dir, "rev-parse", "HEAD")
	git(t, dir, "update-ref", "refs/pull/7/head", prSHA)
	git(t, dir, "checkout", "-q", "main")
	git(t, dir, "checkout", "-q", "--orphan", "stray")
	git(t, dir, "rm", "-rqf", ".")
	write(t, dir, "s.txt", "s")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "stray")
	strayPR = git(t, dir, "rev-parse", "HEAD")
	git(t, dir, "update-ref", "refs/pull/8/head", strayPR)
	git(t, dir, "checkout", "-q", "main")
	return
}

func TestLocalGitFetchesTheHeadAndListsEveryChangedPathIncludingRenames(t *testing.T) {
	dir, mainSHA, prSHA, _ := fixture(t)
	scratch := t.TempDir()
	git(t, scratch, "init", "-q")
	git(t, scratch, "fetch", "-q", dir, "main")
	g := &LocalGit{Dir: scratch, RemoteURL: dir}
	got, err := g.FetchPullHead(context.Background(), 7)
	if err != nil || got != prSHA {
		t.Fatalf("fetch: %q %v", got, err)
	}
	files, err := g.ChangedFiles(context.Background(), mainSHA, prSHA)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{".github/workflows/ci.yml": true, "internal/x.go": true, "a.txt": true, "b.txt": true}
	if len(files) != len(want) {
		t.Fatalf("files %v", files)
	}
	for _, c := range files {
		f := c.Path
		if !want[f] {
			t.Errorf("unexpected %q in %v (a rename must be listed as both paths)", f, files)
		}
	}
	if ok, err := g.IsAncestor(context.Background(), mainSHA, prSHA); err != nil || !ok {
		t.Errorf("main is an ancestor of the pull request head: %v %v", ok, err)
	}
}

func TestLocalGitDetectsAHeadThatDoesNotDescendFromMain(t *testing.T) {
	dir, mainSHA, _, stray := fixture(t)
	scratch := t.TempDir()
	git(t, scratch, "init", "-q")
	g := &LocalGit{Dir: scratch, RemoteURL: dir}
	if _, err := g.FetchPullHead(context.Background(), 8); err != nil {
		t.Fatal(err)
	}
	git(t, scratch, "fetch", "-q", dir, "main")
	if ok, err := g.IsAncestor(context.Background(), mainSHA, stray); err != nil || ok {
		t.Errorf("an unrelated head must not descend from main: %v %v", ok, err)
	}
}

func TestLocalGitRefusesBadArguments(t *testing.T) {
	g := &LocalGit{Dir: t.TempDir(), RemoteURL: "x"}
	if _, err := g.FetchPullHead(context.Background(), 0); err == nil {
		t.Error("pull request 0 was accepted")
	}
	if _, err := g.ChangedFiles(context.Background(), "--output=x", "HEAD"); err == nil {
		t.Error("an option-like base was accepted")
	}
	if _, err := g.IsAncestor(context.Background(), "main", "not a sha"); err == nil {
		t.Error("a non-commit-id argument was accepted")
	}
}

func TestTheGiteaTipIsReadFromTheRemote(t *testing.T) {
	dir, mainSHA, _, _ := fixture(t)
	g := &GiteaGit{Dir: t.TempDir(), Remote: dir, Branch: "main"}
	got, err := g.GiteaMainTip(context.Background())
	if err != nil || got != mainSHA {
		t.Errorf("%q %v", got, err)
	}
	g.Branch = "missing"
	if _, err := g.GiteaMainTip(context.Background()); err == nil {
		t.Error("a missing branch must be an error")
	}
}

func TestLocalGitReportsFileModes(t *testing.T) {
	dir, mainSHA, _, _ := fixture(t)
	git(t, dir, "checkout", "-q", "-b", "modes", "main")
	write(t, dir, "ok.txt", "x")
	if err := os.Symlink("../../Makefile", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "modes")
	head := git(t, dir, "rev-parse", "HEAD")
	g := &LocalGit{Dir: dir, RemoteURL: dir}
	files, err := g.ChangedFiles(context.Background(), mainSHA, head)
	if err != nil {
		t.Fatal(err)
	}
	modes := map[string]string{}
	for _, c := range files {
		modes[c.Path] = c.Mode
	}
	if modes["ok.txt"] != "100644" || modes["link"] != "120000" {
		t.Errorf("modes: %v", modes)
	}
}

func TestLocalGitPinsOnlyAWellFormedRefAndKeepsTheCommit(t *testing.T) {
	dir, _, prSHA, _ := fixture(t)
	g := &LocalGit{Dir: dir, RemoteURL: dir}
	ref := "refs/gh-import/7/" + prSHA
	if err := g.Pin(context.Background(), ref, prSHA); err != nil {
		t.Fatal(err)
	}
	if got := git(t, dir, "rev-parse", ref); got != prSHA {
		t.Errorf("pinned %s, want %s", got, prSHA)
	}
	for _, bad := range []string{"refs/heads/main", "refs/gh-import/7/x", "refs/gh-import/../heads/main", "HEAD", "refs/gh-import/7/" + prSHA + "/x"} {
		if err := g.Pin(context.Background(), bad, prSHA); err == nil {
			t.Errorf("ref %q was accepted", bad)
		}
	}
	if err := g.Pin(context.Background(), ref, "not-a-sha"); err == nil {
		t.Error("a malformed sha was accepted")
	}
}

func TestGitIgnoresTheCallersGitEnvironment(t *testing.T) {
	dir, mainSHA, prSHA, _ := fixture(t)
	other := t.TempDir()
	git(t, other, "init", "-q")
	t.Setenv("GIT_DIR", filepath.Join(other, ".git"))
	t.Setenv("GIT_WORK_TREE", other)
	g := &LocalGit{Dir: dir, RemoteURL: dir}
	if ok, err := g.IsAncestor(context.Background(), mainSHA, prSHA); err != nil || !ok {
		t.Errorf("GIT_DIR in the environment must not redirect the tool: %v %v", ok, err)
	}
}

func bare(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	git(t, d, "init", "-q", "--bare", "-b", "main")
	return d
}

func TestGitPusherPushesMainThenTheBranchUnderALease(t *testing.T) {
	dir, mainSHA, prSHA, strayPR := fixture(t)
	remote := bare(t)
	pu := &GitPusher{Dir: dir, URL: remote, Token: "t"}
	ctx := context.Background()
	ref := "refs/gh-import/7/" + prSHA
	git(t, dir, "update-ref", ref, prSHA)

	if err := pu.Push(ctx, "", mainSHA+":refs/heads/main"); err != nil {
		t.Fatal(err)
	}
	if err := pu.Push(ctx, "", ref+":refs/heads/gh-pr-7"); err != nil {
		t.Fatal(err)
	}
	if got := git(t, remote, "rev-parse", "refs/heads/gh-pr-7"); got != prSHA {
		t.Fatalf("pushed %s", got)
	}
	// replace with a different commit: the lease must name what is there
	ref2 := "refs/gh-import/7/" + strayPR
	git(t, dir, "update-ref", ref2, strayPR)
	if err := pu.Push(ctx, "refs/heads/gh-pr-7:"+mainSHA, ref2+":refs/heads/gh-pr-7"); err == nil {
		t.Error("a lease with the wrong old value must reject the push")
	}
	if err := pu.Push(ctx, "refs/heads/gh-pr-7:"+prSHA, ref2+":refs/heads/gh-pr-7"); err != nil {
		t.Errorf("a correct lease: %v", err)
	}
	// a plain push that is not a fast-forward is rejected by git
	if err := pu.Push(ctx, "", strayPR+":refs/heads/main"); err == nil {
		t.Error("a non-fast-forward push to main went through without force")
	}
}

func TestGitPusherRefusesAnythingButTheTwoShapesItPushes(t *testing.T) {
	dir, mainSHA, prSHA, _ := fixture(t)
	pu := &GitPusher{Dir: dir, URL: bare(t), Token: "t"}
	for _, spec := range []string{
		"+" + mainSHA + ":refs/heads/main", // a forced push of main
		mainSHA + ":refs/heads/other",
		"+refs/gh-import/7/" + prSHA + ":refs/heads/gh-pr-7", // a plus would override a lease
		mainSHA + ":refs/tags/v1",
		"--delete",
		":refs/heads/main",
		"refs/gh-import/7/x:refs/heads/gh-pr-7",
		"+refs/gh-import/7/" + prSHA + ":refs/heads/main",
		"refs/gh-import/7/" + prSHA + ":refs/heads/gh-pr-7 extra",
	} {
		if err := pu.Push(context.Background(), "", spec); err == nil {
			t.Errorf("refspec %q was accepted", spec)
		}
	}
	if err := pu.Push(context.Background(), "refs/heads/main:"+mainSHA, mainSHA+":refs/heads/main"); err == nil {
		t.Error("a lease on main was accepted: only gh-pr-N branches are replaced")
	}
	if err := (&GitPusher{Dir: dir, URL: "", Token: "t"}).Push(context.Background(), "", mainSHA+":refs/heads/main"); err == nil {
		t.Error("an empty remote was accepted")
	}
	if err := (&GitPusher{Dir: dir, URL: "-oProxyCommand=x", Token: "t"}).Push(context.Background(), "", mainSHA+":refs/heads/main"); err == nil {
		t.Error("an option-like remote was accepted")
	}
}

func TestLocalGitListsEachCommitsChangesAgainstItsParent(t *testing.T) {
	dir, mainSHA, _, _ := fixture(t)
	git(t, dir, "checkout", "-q", "-b", "hidden", "main")
	write(t, dir, ".claude/settings.json", "{}")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "adds a hook")
	first := git(t, dir, "rev-parse", "HEAD")
	git(t, dir, "rm", "-q", ".claude/settings.json")
	git(t, dir, "commit", "-q", "-m", "removes it again")
	second := git(t, dir, "rev-parse", "HEAD")
	g := &LocalGit{Dir: dir, RemoteURL: dir}
	net, err := g.ChangedFiles(context.Background(), mainSHA, second)
	if err != nil || len(net) != 0 {
		t.Fatalf("the net diff hides the file: %v %v", net, err)
	}
	c1, err := g.CommitChanges(context.Background(), first)
	if err != nil || len(c1) != 1 || c1[0].Path != ".claude/settings.json" || c1[0].Mode != "100644" {
		t.Errorf("first commit: %v %v", c1, err)
	}
	c2, err := g.CommitChanges(context.Background(), second)
	if err != nil || len(c2) != 1 || c2[0].Path != ".claude/settings.json" || c2[0].Mode != "100644" {
		t.Errorf("a deletion is judged by what the path was, and must still be listed: %v %v", c2, err)
	}
	if _, err := g.CommitChanges(context.Background(), "HEAD"); err == nil {
		t.Error("a non-commit-id argument was accepted")
	}
}

func TestADeletedSymlinkIsStillASymlink(t *testing.T) {
	dir, _, _, _ := fixture(t)
	git(t, dir, "checkout", "-q", "-b", "sym", "main")
	if err := os.Symlink("x", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "link")
	git(t, dir, "rm", "-q", "link")
	git(t, dir, "commit", "-q", "-m", "unlink")
	del := git(t, dir, "rev-parse", "HEAD")
	g := &LocalGit{Dir: dir, RemoteURL: dir}
	cs, err := g.CommitChanges(context.Background(), del)
	if err != nil || len(cs) != 1 || cs[0].Mode != "120000" {
		t.Errorf("deleting a symlink must report its old mode: %v %v", cs, err)
	}
}

func TestLocalGitListsTheTreeAndIgnoresDiffRelative(t *testing.T) {
	dir, mainSHA, prSHA, _ := fixture(t)
	g := &LocalGit{Dir: dir, RemoteURL: dir}
	paths, err := g.TreePaths(context.Background(), mainSHA)
	if err != nil || len(paths) != 1 || paths[0] != "a.txt" {
		t.Errorf("%v %v", paths, err)
	}
	// the owner's global diff.relative would hide changes outside the current directory
	git(t, dir, "config", "diff.relative", "true")
	sub := filepath.Join(dir, "internal")
	if err := os.MkdirAll(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	g2 := &LocalGit{Dir: sub, RemoteURL: dir}
	files, err := g2.ChangedFiles(context.Background(), mainSHA, prSHA)
	if err != nil || len(files) != 4 {
		t.Errorf("diff.relative must not hide changes elsewhere in the tree: %v %v", files, err)
	}
}

func TestEachPullRequestIsFetchedIntoItsOwnRef(t *testing.T) {
	dir, _, prSHA, stray := fixture(t)
	scratch := t.TempDir()
	git(t, scratch, "init", "-q")
	g := &LocalGit{Dir: scratch, RemoteURL: dir}
	a, err := g.FetchPullHead(context.Background(), 7)
	if err != nil || a != prSHA {
		t.Fatal(a, err)
	}
	if _, err := g.FetchPullHead(context.Background(), 8); err != nil {
		t.Fatal(err)
	}
	// the second fetch must not have replaced what the first one gave (a shared FETCH_HEAD would)
	if got := git(t, scratch, "rev-parse", "refs/gh-import/7/fetched"); got != prSHA {
		t.Errorf("pull request 7 now points at %s", got)
	}
	if got := git(t, scratch, "rev-parse", "refs/gh-import/8/fetched"); got != stray {
		t.Errorf("pull request 8 points at %s", got)
	}
}

// git must not leave a background gc or maintenance process behind after a fetch: it writes into the repository after the command
// returned (a test's TempDir cleanup failed with "directory not empty"; on a real clone it is a process nobody waits for).
func TestGitIsRunWithoutBackgroundMaintenance(t *testing.T) {
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	for name, run := range map[string]func(context.Context, string, ...string) (string, error){"runGit": runGit, "runGitIsolated": runGitIsolated} {
		for key, want := range map[string]string{"gc.auto": "0", "maintenance.auto": "false"} {
			out, err := run(context.Background(), dir, "config", "--get", key)
			if err != nil || strings.TrimSpace(out) != want {
				t.Errorf("%s: %s = %q (%v), want %q", name, key, out, err, want)
			}
		}
	}
}
