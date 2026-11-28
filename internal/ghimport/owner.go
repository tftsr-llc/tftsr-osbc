// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	recordBranchRe = regexp.MustCompile(`^record-contributor-[0-9]+$`)
	ansiRe         = regexp.MustCompile("\x1b\\[[0-9;]*[A-Za-z]")
	pullURLRe      = regexp.MustCompile(`https://[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]+/pulls/[0-9]+`)
)

// ClosePull closes a pull request of the staging repository.
func (g *GiteaAPI) ClosePull(ctx context.Context, n int) error {
	if n <= 0 {
		return errors.New("not a pull request number")
	}
	_, err := g.do(ctx, http.MethodPatch, fmt.Sprintf("/pulls/%d", n), map[string]string{"state": "closed"}, nil)
	return err
}

// PullState implements GitHubWriter.
func (c *GitHubCLI) PullState(ctx context.Context, n int) (PullState, error) {
	if n <= 0 {
		return PullState{}, errors.New("not a pull request number")
	}
	var v struct {
		State  string `json:"state"`
		Merged bool   `json:"merged"`
		Head   struct {
			SHA string `json:"sha"`
		} `json:"head"`
		User struct {
			Login string `json:"login"`
		} `json:"user"`
	}
	if err := c.api(ctx, false, fmt.Sprintf("repos/%s/pulls/%d", c.Repo, n), &v); err != nil {
		return PullState{}, err
	}
	return PullState{SHA: strings.ToLower(v.Head.SHA), Open: v.State == "open" && !v.Merged, AuthorLogin: v.User.Login}, nil
}

// CloseWithComment implements GitHubWriter: the owner's own gh login closes the pull request with a comment.
func (c *GitHubCLI) CloseWithComment(ctx context.Context, n int, comment string) error {
	if !repoRe.MatchString(c.Repo) {
		return fmt.Errorf("the repository %q is not owner/name", c.Repo)
	}
	if n <= 0 {
		return errors.New("not a pull request number")
	}
	if strings.TrimSpace(comment) == "" {
		return errors.New("a comment is required")
	}
	_, err := c.Run(ctx, "--hostname", "github.com", "pr", "close", fmt.Sprint(n), "--repo", "github.com/"+c.Repo, "--comment", comment)
	return err
}

// OwnerGit is the primary repository as the owner's own git (credentials, signing and identity come from the owner's configuration) sees it.
type OwnerGit struct {
	Dir    string
	Remote string // the primary's remote name (or, in tests, a path)
	// Tea runs the tea command (the owner's own login) in dir and returns its output. Nil means the real one.
	Tea func(ctx context.Context, dir string, args ...string) ([]byte, error)
}

func (o *OwnerGit) check(ctx context.Context) error {
	if o.Remote == "" || strings.HasPrefix(o.Remote, "-") {
		return errors.New("the primary's remote is required")
	}
	where := o.Remote
	if out, err := runGitLine(ctx, o.Dir, "config", "--get", "remote."+o.Remote+".url"); err == nil && out != "" {
		where = out
	}
	if strings.Contains(strings.ToLower(where), "github") {
		return fmt.Errorf("the remote %q points at GitHub: it must be the primary repository", o.Remote)
	}
	return nil
}

// Contains implements Primary.
func (o *OwnerGit) Contains(ctx context.Context, sha string) (bool, error) {
	if !shaRe.MatchString(sha) {
		return false, errors.New("not a full commit id")
	}
	if err := o.check(ctx); err != nil {
		return false, err
	}
	const ref = "refs/gh-import/primary-main"
	if _, err := runGit(ctx, o.Dir, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--", o.Remote, "+refs/heads/main:"+ref); err != nil {
		return false, fmt.Errorf("cannot fetch the primary's main: %w", err)
	}
	if _, err := runGit(ctx, o.Dir, "cat-file", "-e", sha+"^{commit}"); err != nil {
		return false, fmt.Errorf("the commit %s is not in this clone: import it first", short(sha))
	}
	_, err := runGit(ctx, o.Dir, "merge-base", "--is-ancestor", sha, ref)
	if err == nil {
		return true, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 1 {
		return false, nil
	}
	return false, err
}

func allowedRecordPath(p string) bool { return p == ledgerPath || p == contributorsPath }

// ReadFile implements Primary: only the two files the tool records in.
func (o *OwnerGit) ReadFile(ctx context.Context, commit, path string) (string, error) {
	if !shaRe.MatchString(commit) || !allowedRecordPath(path) {
		return "", fmt.Errorf("refusing to read %q at %q", path, commit)
	}
	return runGit(ctx, o.Dir, "show", commit+":"+path)
}

// Push implements Primary: a plain push of the commit to main. It fails unless main is an ancestor of the commit.
func (o *OwnerGit) Push(ctx context.Context, sha string) error {
	if !shaRe.MatchString(sha) {
		return errors.New("not a full commit id")
	}
	if err := o.check(ctx); err != nil {
		return err
	}
	if out, err := runGitCombined(ctx, o.Dir, nil, "push", "--porcelain", "--no-recurse-submodules", "--", o.Remote, sha+":refs/heads/main"); err != nil {
		return fmt.Errorf("git push failed: %s", out)
	}
	return nil
}

func runGitCombined(ctx context.Context, dir string, extraEnv []string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	full := append([]string{"-C", dir, "-c", "protocol.ext.allow=never", "-c", "core.hooksPath=/dev/null"}, args...)
	cmd := exec.CommandContext(ctx, "git", full...) //nolint:gosec // arguments are validated by the callers
	cmd.Env = append(cleanEnv(), extraEnv...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// RecordBranch implements Primary. The commit is made with git plumbing and a private index, so the owner's working tree and index are never touched.
func (o *OwnerGit) RecordBranch(ctx context.Context, base, branch string, files map[string]string, message string) error {
	if !shaRe.MatchString(base) || !recordBranchRe.MatchString(branch) || len(files) == 0 || strings.TrimSpace(message) == "" {
		return errors.New("a base commit, a record-contributor-N branch, files and a message are required")
	}
	for p := range files {
		if !allowedRecordPath(p) {
			return fmt.Errorf("refusing to record %q: only the ledger and CONTRIBUTORS.md", p)
		}
	}
	if err := o.check(ctx); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "gh-import-index-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	idx := []string{"GIT_INDEX_FILE=" + filepath.Join(tmp, "index")}
	if out, err := runGitCombined(ctx, o.Dir, idx, "read-tree", base); err != nil {
		return fmt.Errorf("read-tree: %s", out)
	}
	for p, content := range files {
		blob, err := hashObject(ctx, o.Dir, content)
		if err != nil {
			return err
		}
		if out, err := runGitCombined(ctx, o.Dir, idx, "update-index", "--add", "--cacheinfo", "100644,"+blob+","+p); err != nil {
			return fmt.Errorf("update-index: %s", out)
		}
	}
	tree, err := runGitCombined(ctx, o.Dir, idx, "write-tree")
	if err != nil {
		return fmt.Errorf("write-tree: %s", tree)
	}
	commit, err := runGitCombined(ctx, o.Dir, nil, "commit-tree", tree, "-p", base, "-m", message)
	if err != nil || !shaRe.MatchString(commit) {
		return fmt.Errorf("commit-tree: %s", commit)
	}
	if out, err := runGitCombined(ctx, o.Dir, nil, "push", "--porcelain", "--no-recurse-submodules", "--", o.Remote, commit+":refs/heads/"+branch); err != nil {
		return fmt.Errorf("pushing the record branch: %s", out)
	}
	return nil
}

func hashObject(ctx context.Context, dir, content string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-C", dir, "hash-object", "-w", "--stdin") //nolint:gosec // fixed arguments
	cmd.Env = cleanEnv()
	cmd.Stdin = bytes.NewBufferString(content)
	out, err := cmd.Output()
	sha := strings.TrimSpace(string(out))
	if err != nil || !shaRe.MatchString(sha) {
		return "", errors.New("hash-object failed")
	}
	return sha, nil
}

// CreatePull implements Primary with the owner's own tea login.
func (o *OwnerGit) CreatePull(ctx context.Context, head, title, body string) (string, error) {
	if !recordBranchRe.MatchString(head) {
		return "", errors.New("only a record-contributor-N branch gets a pull request from this tool")
	}
	run := o.Tea
	if run == nil {
		run = func(ctx context.Context, dir string, args ...string) ([]byte, error) {
			ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, "tea", args...) //nolint:gosec // arguments are built by this package
			cmd.Dir = dir
			return cmd.Output()
		}
	}
	out, err := run(ctx, o.Dir, "pulls", "create", "--head", head, "--base", "main", "--title", title, "--description", body)
	if err != nil {
		return "", fmt.Errorf("tea pulls create: %w", err)
	}
	m := pullURLRe.FindString(ansiRe.ReplaceAllString(string(out), ""))
	if m == "" {
		return "", errors.New("tea did not report the address of the pull request")
	}
	return m, nil
}
