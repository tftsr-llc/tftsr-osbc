// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var remoteNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,60}$`)

var pinRefRe = regexp.MustCompile(`^refs/gh-import/[0-9]+/[0-9a-f]{40}$`)

// cleanEnv is the environment git runs in: the caller's GIT_* variables (GIT_DIR, GIT_WORK_TREE, GIT_CONFIG_*, GIT_EXEC_PATH ...) could redirect
// the tool to another repository or configuration, so they are dropped.
func cleanEnv() []string {
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "GIT_") {
			env = append(env, e)
		}
	}
	return append(env, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1")
}

// LocalGit reads the pull request's commits with the git on the owner's machine, in Dir (a clone that has the primary repository's main).
type LocalGit struct {
	Dir       string
	RemoteURL string // where refs/pull/N/head is fetched from (the public repository's URL)
}

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	// No external transports, no hooks, and every received object is checked.
	full := append([]string{"-C", dir, "-c", "protocol.ext.allow=never", "-c", "core.hooksPath=/dev/null", "-c", "transfer.fsckObjects=true", "-c", "gc.auto=0", "-c", "maintenance.auto=false"}, args...)
	cmd := exec.CommandContext(ctx, "git", full...) //nolint:gosec // arguments are validated by the callers
	cmd.Env = cleanEnv()
	out, err := cmd.Output()
	return string(out), err
}

// runGitIsolated runs git without the owner's global and XDG configuration (insteadOf rewrites, credential helpers, proxy settings),
// without a credential helper, and without following redirects. It is for talking to hosts that need no credentials (GitHub's public
// repository) and for the push, where the only credential is the staging bot's token.
func runGitIsolated(ctx context.Context, dir string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	full := append([]string{"-C", dir, "-c", "protocol.ext.allow=never", "-c", "core.hooksPath=/dev/null", "-c", "transfer.fsckObjects=true", "-c", "gc.auto=0", "-c", "maintenance.auto=false",
		"-c", "credential.helper=", "-c", "http.followRedirects=false"}, args...)
	cmd := exec.CommandContext(ctx, "git", full...) //nolint:gosec // arguments are validated by the callers
	cmd.Env = append(cleanEnv(), "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.Output()
	return string(out), err
}

// runGitLine is runGit for single-line answers.
func runGitLine(ctx context.Context, dir string, args ...string) (string, error) {
	out, err := runGit(ctx, dir, args...)
	return strings.TrimSpace(out), err
}

// FetchPullHead implements Git. The head is fetched into a ref of its own (never FETCH_HEAD, which any other fetch in the same
// clone overwrites), and read back from that ref.
func (g *LocalGit) FetchPullHead(ctx context.Context, n int) (string, error) {
	if n <= 0 {
		return "", fmt.Errorf("%d is not a pull request number", n)
	}
	ref := fmt.Sprintf("refs/gh-import/%d/fetched", n)
	if _, err := runGitIsolated(ctx, g.Dir, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--", g.RemoteURL, fmt.Sprintf("+refs/pull/%d/head:%s", n, ref)); err != nil {
		return "", fmt.Errorf("fetching refs/pull/%d/head: %w", n, err)
	}
	sha, err := runGitLine(ctx, g.Dir, "rev-parse", "--verify", ref+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("the fetched head is not a commit: %w", err)
	}
	if !shaRe.MatchString(sha) {
		return "", errors.New("the fetched head is not a commit id")
	}
	return sha, nil
}

// parseRaw reads `git diff --raw -z --no-abbrev` output: ":oldmode newmode oldsha newsha status\0path\0" repeated. A deleted path has
// mode 000000 now, so it is judged by what it was (deleting a symlink or a submodule is still a symlink or submodule change).
func parseRaw(out string) ([]Change, error) {
	if out == "" {
		return nil, nil
	}
	fields := strings.Split(out, "\x00")
	if len(fields)%2 != 1 || fields[len(fields)-1] != "" {
		return nil, fmt.Errorf("unexpected git diff output (%d fields)", len(fields))
	}
	var changes []Change
	for i := 0; i+1 < len(fields); i += 2 {
		meta := strings.Fields(strings.TrimPrefix(fields[i], ":"))
		if len(meta) != 5 {
			return nil, fmt.Errorf("unexpected git diff output %q", fields[i])
		}
		mode := meta[1]
		if meta[4] == "D" {
			mode = meta[0]
		}
		changes = append(changes, Change{Path: fields[i+1], Mode: mode})
	}
	return changes, nil
}

// ChangedFiles implements Git. Renames are not detected, so both the old and the new path are listed, each with its new mode.
// --no-relative: the owner's own diff.relative setting must not hide changes outside the directory the tool runs in.
func (g *LocalGit) ChangedFiles(ctx context.Context, base, head string) ([]Change, error) {
	if !shaRe.MatchString(base) || !shaRe.MatchString(head) {
		return nil, errors.New("base and head must be full commit ids")
	}
	out, err := runGit(ctx, g.Dir, "diff", "--raw", "--no-renames", "--no-relative", "-z", "--no-abbrev", base, head, "--")
	if err != nil {
		return nil, err
	}
	return parseRaw(out)
}

// CommitChanges implements Git: what one commit changes against its first parent.
func (g *LocalGit) CommitChanges(ctx context.Context, sha string) ([]Change, error) {
	if !shaRe.MatchString(sha) {
		return nil, errors.New("not a full commit id")
	}
	out, err := runGit(ctx, g.Dir, "diff", "--raw", "--no-renames", "--no-relative", "-z", "--no-abbrev", sha+"^1", sha, "--")
	if err != nil {
		return nil, err
	}
	return parseRaw(out)
}

// TreePaths implements Git: every path of the commit's tree.
func (g *LocalGit) TreePaths(ctx context.Context, commit string) ([]string, error) {
	if !shaRe.MatchString(commit) {
		return nil, errors.New("not a full commit id")
	}
	out, err := runGit(ctx, g.Dir, "ls-tree", "-r", "--name-only", "-z", "--full-tree", commit)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, p := range strings.Split(out, "\x00") {
		if p != "" {
			paths = append(paths, p)
		}
	}
	return paths, nil
}

// Pin implements Git.
func (g *LocalGit) Pin(ctx context.Context, ref, sha string) error {
	if !pinRefRe.MatchString(ref) || !shaRe.MatchString(sha) || !strings.HasSuffix(ref, "/"+strings.ToLower(sha)) {
		return fmt.Errorf("refusing to pin %q at %q", ref, sha)
	}
	_, err := runGit(ctx, g.Dir, "update-ref", ref, strings.ToLower(sha))
	return err
}

// IsAncestor implements Git.
func (g *LocalGit) IsAncestor(ctx context.Context, ancestor, descendant string) (bool, error) {
	if !shaRe.MatchString(ancestor) || !shaRe.MatchString(descendant) {
		return false, errors.New("both arguments must be full commit ids")
	}
	_, err := runGit(ctx, g.Dir, "merge-base", "--is-ancestor", ancestor, descendant)
	if err == nil {
		return true, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 1 {
		return false, nil
	}
	return false, err
}

// GiteaGit reads the primary repository's main tip with `git ls-remote` (the owner's own credentials in git).
type GiteaGit struct {
	Dir    string
	Remote string // a remote name or URL
	Branch string
}

// GiteaMainTip implements Gitea.
func (g *GiteaGit) GiteaMainTip(ctx context.Context) (string, error) {
	if !pathRe.MatchString(g.Branch) {
		return "", fmt.Errorf("%q is not a branch name", g.Branch)
	}
	out, err := runGitLine(ctx, g.Dir, "ls-remote", "--", g.Remote, "refs/heads/"+g.Branch)
	if err != nil {
		return "", err
	}
	f := strings.Fields(out)
	if len(f) != 2 || !shaRe.MatchString(f[0]) || f[1] != "refs/heads/"+g.Branch {
		return "", fmt.Errorf("the primary repository has no branch %s", g.Branch)
	}
	return f[0], nil
}

var (
	pushSpecRe  = regexp.MustCompile(`^(?:[0-9a-f]{40}:refs/heads/main|refs/gh-import/[0-9]+/[0-9a-f]{40}:refs/heads/gh-pr-[0-9]+)$`)
	pushLeaseRe = regexp.MustCompile(`^refs/heads/gh-pr-[0-9]+:[0-9a-f]{40}$`)
)

// GitPusher pushes to the staging repository over https with the bot's token. It pushes only two shapes, nothing else: a fast-forward
// of main to a commit id (never forced), and the pinned verified commit to a branch gh-pr-N (replaced only under a lease: a `+` in a refspec would force unconditionally and override the lease, so it is refused).
type GitPusher struct {
	Dir   string
	URL   string // the staging repository's clone URL
	Token string
}

// command builds the git command line and environment of one push. The token is in the environment only (never argv, the remote URL or
// .git/config), scoped to the staging URL (git sends a header whose key is http.<url>.extraHeader only to that URL), the owner's global
// configuration is ignored (url.*.insteadOf could send the push to another host; a credential helper could store or erase the owner's own
// credentials), and redirects are not followed (git would send the follow-up request, header included, to the redirect target).
func (g *GitPusher) command(lease string, refspecs ...string) (args, env []string) {
	args = []string{"-C", g.Dir, "-c", "protocol.ext.allow=never", "-c", "core.hooksPath=/dev/null", "-c", "credential.helper=",
		"-c", "http.followRedirects=false", "push", "--porcelain", "--no-recurse-submodules"}
	if lease != "" {
		args = append(args, "--force-with-lease="+lease)
	}
	args = append(args, "--", g.URL)
	args = append(args, refspecs...)
	env = append(cleanEnv(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http."+g.URL+".extraHeader", "GIT_CONFIG_VALUE_0=Authorization: token "+g.Token)
	return args, env
}

// Push implements Pusher.
func (g *GitPusher) Push(ctx context.Context, lease string, refspecs ...string) error {
	if g.URL == "" || strings.HasPrefix(g.URL, "-") || g.Token == "" {
		return errors.New("the staging remote and its token are required")
	}
	if len(refspecs) == 0 {
		return errors.New("nothing to push")
	}
	for _, r := range refspecs {
		if !pushSpecRe.MatchString(r) {
			return fmt.Errorf("refusing to push %q", r)
		}
	}
	if lease != "" && !pushLeaseRe.MatchString(lease) {
		return fmt.Errorf("refusing the lease %q", lease)
	}
	args, env := g.command(lease, refspecs...)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // every argument is validated above
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git push failed: %s", strings.ReplaceAll(strings.TrimSpace(string(out)), g.Token, "<token>"))
	}
	return nil
}

// ParseRemoteURL reads the host and the owner/name of a repository from a clone URL: https, ssh:// and the scp-like git@host:owner/name
// forms. A URL with a password, a local path, or anything with more or fewer than two path segments is refused.
func ParseRemoteURL(raw string) (host, repo string, err error) {
	if raw == "" || strings.HasPrefix(raw, "-") {
		return "", "", errors.New("not a remote URL")
	}
	var path string
	switch {
	case strings.Contains(raw, "://"):
		u, e := url.Parse(raw)
		if e != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http" && u.Scheme != "ssh") {
			return "", "", fmt.Errorf("%q is not an https or ssh remote URL", raw)
		}
		if _, hasPassword := u.User.Password(); hasPassword {
			return "", "", errors.New("a remote URL with a password is refused")
		}
		host, path = u.Hostname(), u.Path
	case strings.Contains(raw, "@") && strings.Contains(raw, ":") && !strings.HasPrefix(raw, "/"):
		after := raw[strings.Index(raw, "@")+1:]
		i := strings.Index(after, ":")
		host, path = after[:i], after[i+1:]
	default:
		return "", "", fmt.Errorf("%q is not a remote URL with a host", raw)
	}
	path = strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	parts := strings.Split(path, "/")
	if len(parts) != 2 || !repoRe.MatchString(path) || host == "" {
		return "", "", fmt.Errorf("%q does not name an owner/name repository", raw)
	}
	return strings.ToLower(host), path, nil
}

// PrimaryRemote returns the host and the owner/name of a CONFIGURED remote of the clone in dir (a remote name, never a URL).
func PrimaryRemote(ctx context.Context, dir, remote string) (host, repo string, err error) {
	if remote == "" || strings.HasPrefix(remote, "-") || !remoteNameRe.MatchString(remote) {
		return "", "", fmt.Errorf("%q is not a remote name", remote)
	}
	out, err := runGitLine(ctx, dir, "config", "--get", "remote."+remote+".url")
	if err != nil || out == "" {
		return "", "", fmt.Errorf("the clone has no remote named %q", remote)
	}
	return ParseRemoteURL(out)
}

// SameHost reports whether the https address rawURL is on exactly the host (no userinfo, no look-alike, no plain http).
func SameHost(rawURL, host string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" {
		return false
	}
	return strings.EqualFold(u.Hostname(), host)
}

// LoadCLA reads the CLA version and the signatory ledger from the primary repository's main COMMIT, never from the working tree
// (a dirty or wrong branch must not be able to add a signatory), and returns that commit so the gate can require it to be the
// main it verified. Main is fetched into a ref of its own, so a fetch of a pull request in the same clone cannot be mistaken for it.
// remote is a configured remote name or a URL; anything that looks like GitHub is refused (the "main is the same on both sides"
// check would compare GitHub with itself).
func LoadCLA(ctx context.Context, dir, remote string) (version string, ledger Ledger, tip string, err error) {
	if remote == "" || strings.HasPrefix(remote, "-") {
		return "", nil, "", errors.New("the primary repository's remote is required")
	}
	where := remote
	if out, e := runGitLine(ctx, dir, "config", "--get", "remote."+remote+".url"); e == nil && out != "" {
		where = out
	}
	if strings.Contains(strings.ToLower(where), "github") {
		return "", nil, "", fmt.Errorf("the remote %q points at GitHub (or something that looks like it): it must be the primary repository", remote)
	}
	const ref = "refs/gh-import/primary-main"
	if _, e := runGit(ctx, dir, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--", remote, "+refs/heads/main:"+ref); e != nil {
		return "", nil, "", fmt.Errorf("cannot fetch main from the primary repository: %w", e)
	}
	tip, err = runGitLine(ctx, dir, "rev-parse", "--verify", ref+"^{commit}")
	if err != nil || !shaRe.MatchString(tip) {
		return "", nil, "", errors.New("the primary repository's main is not a commit")
	}
	version, err = runGitLine(ctx, dir, "show", tip+":cla/VERSION")
	if err != nil {
		return "", nil, "", fmt.Errorf("cla/VERSION is not in main: %w", err)
	}
	text, err := runGit(ctx, dir, "show", tip+":cla/github/ledger.txt")
	if err != nil {
		return "", nil, "", fmt.Errorf("cla/github/ledger.txt is not in main: %w", err)
	}
	ledger, err = ParseLedger(strings.NewReader(text))
	return version, ledger, tip, err
}
