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

// scripts/check-no-ai-cites.sh fails a pull request whose commit messages, title or description mention an AI assistant (the owner's rule:
// nothing in this repository's history or pull requests says that a tool wrote it). CI runs it on every pull request.

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), "git", args...) //nolint:gosec // test helper, git with arguments from this file
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@example.org")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func runCites(t *testing.T, dir, rng, title, body string) (string, error) {
	t.Helper()
	script, err := filepath.Abs("../../scripts/check-no-ai-cites.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), "sh", script, rng) //nolint:gosec // the repository's own script
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PR_TITLE="+title, "PR_BODY="+body)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func commitWith(t *testing.T, message string) (string, string) {
	t.Helper()
	return commitAs(t, message, "T")
}

func commitAs(t *testing.T, message, author string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q")
	gitIn(t, dir, "commit", "-q", "--allow-empty", "-m", "base")
	base := gitIn(t, dir, "rev-parse", "HEAD")
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, dir, "add", "f")
	gitIn(t, dir, "-c", "user.name="+author, "commit", "-q", "--author="+author+" <t@example.org>", "-m", message)
	return dir, base + ".." + gitIn(t, dir, "rev-parse", "HEAD")
}

func TestNoAICitesCleanChangePasses(t *testing.T) {
	dir, rng := commitWith(t, "fix: a plain change\n\nA body that says what and why.")
	if out, err := runCites(t, dir, rng, "fix: a plain change", "What and why."); err != nil {
		t.Fatalf("a clean change was refused: %v\n%s", err, out)
	}
}

func TestNoAICitesRefusals(t *testing.T) {
	cases := []struct {
		name, message, title, body string
	}{
		{"co-author trailer", "fix: x\n\nCo-Authored-By: Some Assistant <noreply@example.org>", "t", "b"},
		{"session trailer", "fix: x\n\nClaude-Session: https://example.org/s", "t", "b"},
		{"the name in the body", "fix: x\n\nwritten by claude", "t", "b"},
		{"the vendor in the subject", "fix: anthropic thing", "t", "b"},
		{"generated-with line in the description", "fix: x", "t", "Generated with Claude Code"},
		{"robot emoji in the description", "fix: x", "t", "all good \U0001F916"},
		{"the name in the title", "fix: x", "Claude fixes", "b"},
		{"ai-assisted in the description", "fix: x", "t", "This was AI-assisted."},
		{"the emoji as a shortcode", "fix: x", "t", "all good :robot:"},
		{"a trailer with two spaces", "fix: x\n\nCo-Authored  By: A <a@example.org>", "t", "b"},
		{"generated with an AI tool", "fix: x", "t", "Generated  with an AI tool"},
		{"mixed case trailer", "fix: x\n\nco-authored-by: A <a@example.org>", "t", "b"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir, rng := commitWith(t, c.message)
			out, err := runCites(t, dir, rng, c.title, c.body)
			if err == nil {
				t.Fatalf("accepted: %q %q %q\n%s", c.message, c.title, c.body, out)
			}
			if strings.Contains(out, "a@example.org") || strings.Contains(out, "noreply@example.org") {
				t.Fatalf("the refusal repeats the offending text: %s", out)
			}
		})
	}
}

func TestNoAICitesNeedsARange(t *testing.T) {
	script, err := filepath.Abs("../../scripts/check-no-ai-cites.sh")
	if err != nil {
		t.Fatal(err)
	}
	if err := exec.CommandContext(context.Background(), "sh", script).Run(); err == nil { //nolint:gosec // the repository's own script
		t.Fatal("ran without a range")
	}
}

func TestNoAICitesOrdinaryGeneratedWithIsNotARefusal(t *testing.T) {
	dir, rng := commitWith(t, "test: regenerate the mocks\n\nThe mocks are generated with mockgen.")
	if out, err := runCites(t, dir, rng, "test: regenerate the mocks", "Generated with the usual tool."); err != nil {
		t.Fatalf("ordinary wording refused: %v\n%s", err, out)
	}
}

func TestNoAICitesChecksAuthorAndCommitter(t *testing.T) {
	dir, rng := commitAs(t, "fix: x", "Claude")
	if out, err := runCites(t, dir, rng, "t", "b"); err == nil {
		t.Fatalf("an author name that cites the tool was accepted\n%s", out)
	}
}

func TestNoAICitesRangeCannotBeAnOption(t *testing.T) {
	dir, _ := commitWith(t, "fix: a clean change")
	for _, rng := range []string{"--all", "--branches", "-n1"} {
		if out, err := runCites(t, dir, rng, "t", "b"); err == nil {
			t.Fatalf("%s was read as an option and accepted\n%s", rng, out)
		}
	}
}
