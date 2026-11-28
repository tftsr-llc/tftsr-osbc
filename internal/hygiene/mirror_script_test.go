// SPDX-License-Identifier: AGPL-3.0-only

package hygiene

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const mirrorScript = "scripts/mirror-to-github.sh"

func sh(t *testing.T, dir string, env []string, name string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), name, args...) //nolint:gosec // test helper with constant commands
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func gitT(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := sh(t, dir, []string{"GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@example.org"},
		"git", append([]string{"-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return out
}

type mirrorFixture struct {
	work, primary, github, script string
	env                           []string
}

func newMirror(t *testing.T) mirrorFixture {
	t.Helper()
	tmp := t.TempDir()
	f := mirrorFixture{work: filepath.Join(tmp, "work"), primary: filepath.Join(tmp, "primary.git"), github: filepath.Join(tmp, "github.git")}
	for _, d := range []string{f.primary, f.github} {
		gitT(t, tmp, "init", "-q", "--bare", d)
	}
	gitT(t, tmp, "clone", "-q", f.primary, f.work)
	for _, n := range []string{"one", "two"} {
		if err := os.WriteFile(filepath.Join(f.work, n+".txt"), []byte(n), 0o600); err != nil {
			t.Fatal(err)
		}
		gitT(t, f.work, "add", "-A")
		gitT(t, f.work, "commit", "-q", "-m", n)
	}
	gitT(t, f.work, "tag", "v1.0.0")
	gitT(t, f.work, "tag", "junk")
	gitT(t, f.work, "branch", "dev")
	gitT(t, f.work, "push", "-q", "origin", "main", "dev", "--tags")
	gitT(t, f.work, "fetch", "-q", "origin")
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	f.script = filepath.Join(root, mirrorScript)
	f.env = []string{"MIRROR_REMOTE=" + f.github, "MIRROR_SKIP_GITLEAKS=1", "MIRROR_REQUIRE_SIGNED_TAGS=0", "GIT_CONFIG_GLOBAL=/dev/null"}
	return f
}

func (f mirrorFixture) run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return sh(t, f.work, f.env, "sh", append([]string{f.script}, args...)...)
}

func (f mirrorFixture) githubRefs(t *testing.T) string {
	t.Helper()
	return gitT(t, f.github, "for-each-ref", "--format=%(refname)")
}

func TestTheMirrorPushesMainAndReleaseTagsOnly(t *testing.T) {
	f := newMirror(t)
	if out, err := f.run(t); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	refs := f.githubRefs(t)
	if !strings.Contains(refs, "refs/heads/main") || !strings.Contains(refs, "refs/tags/v1.0.0") {
		t.Errorf("main and the release tag must be mirrored: %s", refs)
	}
	if strings.Contains(refs, "refs/heads/dev") || strings.Contains(refs, "refs/tags/junk") {
		t.Errorf("only main and v* tags may reach GitHub: %s", refs)
	}
	if got, want := gitT(t, f.github, "rev-parse", "main"), gitT(t, f.work, "rev-parse", "main"); got != want {
		t.Errorf("GitHub main %s, want %s", got, want)
	}
	if out, err := f.run(t); err != nil {
		t.Errorf("a second run with nothing new is a no-op, not an error: %v: %s", err, out)
	}
}

func TestADryRunPushesNothing(t *testing.T) {
	f := newMirror(t)
	if out, err := f.run(t, "--dry-run"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if refs := f.githubRefs(t); refs != "" {
		t.Errorf("a dry run wrote to GitHub: %s", refs)
	}
}

func TestTheMirrorRefusesWhenGitHubHasMovedOnItsOwn(t *testing.T) {
	f := newMirror(t)
	if out, err := f.run(t); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	// somebody pushes an unrelated commit to GitHub's main
	other := t.TempDir()
	gitT(t, other, "clone", "-q", f.github, "x")
	x := filepath.Join(other, "x")
	if err := os.WriteFile(filepath.Join(x, "evil.txt"), []byte("e"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitT(t, x, "add", "-A")
	gitT(t, x, "commit", "-q", "-m", "diverge")
	gitT(t, x, "push", "-q", "origin", "main")
	evil := gitT(t, f.github, "rev-parse", "main")
	// new work on the primary
	if err := os.WriteFile(filepath.Join(f.work, "three.txt"), []byte("3"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitT(t, f.work, "add", "-A")
	gitT(t, f.work, "commit", "-q", "-m", "three")
	gitT(t, f.work, "push", "-q", "origin", "main")
	gitT(t, f.work, "fetch", "-q", "origin")
	if out, err := f.run(t); err == nil {
		t.Errorf("a diverged GitHub main must be refused, never forced: %s", out)
	}
	if got := gitT(t, f.github, "rev-parse", "main"); got != evil {
		t.Errorf("GitHub's main was changed: %s", got)
	}
}

func TestTheMirrorRefusesWhatIsNotYetInThePrimary(t *testing.T) {
	f := newMirror(t)
	if err := os.WriteFile(filepath.Join(f.work, "local-only.txt"), []byte("l"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitT(t, f.work, "add", "-A")
	gitT(t, f.work, "commit", "-q", "-m", "not pushed to the primary")
	if out, err := f.run(t); err == nil {
		t.Errorf("a local main that differs from the primary's must be refused: %s", out)
	}
	if refs := f.githubRefs(t); refs != "" {
		t.Errorf("nothing may be pushed: %s", refs)
	}
}

func TestTheMirrorRefusesATagThatIsNotOnMain(t *testing.T) {
	f := newMirror(t)
	gitT(t, f.work, "checkout", "-q", "dev")
	if err := os.WriteFile(filepath.Join(f.work, "dev.txt"), []byte("d"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitT(t, f.work, "add", "-A")
	gitT(t, f.work, "commit", "-q", "-m", "dev only")
	gitT(t, f.work, "tag", "v9.9.9")
	gitT(t, f.work, "checkout", "-q", "main")
	if out, err := f.run(t); err == nil {
		t.Errorf("a v* tag on a commit that is not on main must be refused: %s", out)
	}
	if refs := f.githubRefs(t); strings.Contains(refs, "v9.9.9") {
		t.Errorf("the tag reached GitHub: %s", refs)
	}
}

func TestTheMirrorFailsClosedWithoutTheSecretScanner(t *testing.T) {
	f := newMirror(t)
	env := []string{"MIRROR_REMOTE=" + f.github, "MIRROR_REQUIRE_SIGNED_TAGS=0", "GIT_CONFIG_GLOBAL=/dev/null", "PATH=/usr/bin:/bin"}
	cmd := exec.CommandContext(context.Background(), "/bin/sh", f.script) //nolint:gosec // test
	cmd.Dir = f.work
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "gitleaks") {
		t.Errorf("without gitleaks (and without MIRROR_SKIP_GITLEAKS=1) the mirror must refuse: %v %s", err, out)
	}
	if refs := f.githubRefs(t); refs != "" {
		t.Errorf("nothing may be pushed: %s", refs)
	}
}

func TestTheMirrorScriptCanNeverForceOrMirrorEverything(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, mirrorScript)) //nolint:gosec // our own script
	if err != nil {
		t.Fatal(err)
	}
	// A mention in a comment is fine; any use in code is not.
	for _, line := range strings.Split(string(b), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "#") {
			continue
		}
		for _, bad := range []string{"--force", "--mirror", "--tags", "--delete", "+refs", "--all", " -f "} {
			if strings.Contains(line, bad) {
				t.Errorf("the mirror script uses %q: %s", bad, trim)
			}
		}
	}
}

func TestTheMirrorScriptPassesShellcheck(t *testing.T) {
	if _, err := exec.LookPath("shellcheck"); err != nil {
		t.Skip("shellcheck is not installed")
	}
	out, err := sh(t, filepath.Join(root), nil, "shellcheck", "-s", "sh", mirrorScript)
	if err != nil {
		t.Errorf("shellcheck: %s", out)
	}
}
