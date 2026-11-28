// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var (
	repoRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`)
	pathRe  = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
	eventRe = regexp.MustCompile(`^[a-z_]+$`)
	shaRe   = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

// GitHubCLI reads GitHub through the `gh` command line tool (the owner's own login; no token is handled here).
type GitHubCLI struct {
	Repo   string // owner/name of the public repository
	Branch string // the base branch, default main
	// Run executes `gh` with the arguments and returns its standard output. Tests replace it.
	Run func(ctx context.Context, args ...string) ([]byte, error)
}

// ExecGH runs the real gh command with a deadline.
func ExecGH(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "gh", args...).Output() //nolint:gosec // arguments are built from validated values only
	if err != nil {
		return nil, fmt.Errorf("gh %s: %w", strings.Join(args[:min(len(args), 2)], " "), err)
	}
	return out, nil
}

func (c *GitHubCLI) api(ctx context.Context, paged bool, endpoint string, into any) error {
	if !repoRe.MatchString(c.Repo) {
		return fmt.Errorf("the repository %q is not owner/name", c.Repo)
	}
	args := []string{"api", "--hostname", "github.com", "-H", "Accept: application/vnd.github+json"}
	if paged {
		args = append(args, "--paginate", "--slurp")
	}
	args = append(args, endpoint)
	out, err := c.Run(ctx, args...)
	if err != nil {
		return err
	}
	return json.Unmarshal(out, into)
}

// flatten joins the pages `gh api --paginate --slurp` returns (an array of pages) into one list of items under key ("" when a page is itself an array).
func flatten(raw json.RawMessage, key string) ([]json.RawMessage, error) {
	var pages []json.RawMessage
	if err := json.Unmarshal(raw, &pages); err != nil {
		return nil, err
	}
	var items []json.RawMessage
	for _, p := range pages {
		if key == "" {
			var arr []json.RawMessage
			if err := json.Unmarshal(p, &arr); err != nil {
				return nil, err
			}
			items = append(items, arr...)
			continue
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(p, &obj); err != nil {
			return nil, err
		}
		var arr []json.RawMessage
		if err := json.Unmarshal(obj[key], &arr); err != nil {
			return nil, err
		}
		items = append(items, arr...)
	}
	return items, nil
}

func (c *GitHubCLI) list(ctx context.Context, endpoint, key string) ([]json.RawMessage, error) {
	var raw json.RawMessage
	if err := c.api(ctx, true, endpoint, &raw); err != nil {
		return nil, err
	}
	return flatten(raw, key)
}

// PullRequest implements GitHub.
func (c *GitHubCLI) PullRequest(ctx context.Context, n int) (PullRequest, error) {
	var v struct {
		State   string `json:"state"`
		Title   string `json:"title"`
		URL     string `json:"html_url"`
		Merged  bool   `json:"merged"`
		Draft   bool   `json:"draft"`
		Body    string `json:"body"`
		Commits int    `json:"commits"`
		Base    struct {
			Ref string `json:"ref"`
		} `json:"base"`
		Head struct {
			SHA  string `json:"sha"`
			Ref  string `json:"ref"`
			Repo *struct {
				FullName string `json:"full_name"`
			} `json:"repo"`
		} `json:"head"`
		User struct {
			Login string `json:"login"`
			ID    int64  `json:"id"`
		} `json:"user"`
	}
	if err := c.api(ctx, false, fmt.Sprintf("repos/%s/pulls/%d", c.Repo, n), &v); err != nil {
		return PullRequest{}, err
	}
	if v.Head.Repo == nil {
		return PullRequest{}, fmt.Errorf("the pull request's fork no longer exists: its runs cannot be matched")
	}
	return PullRequest{Number: n, Title: v.Title, URL: v.URL, State: v.State, Merged: v.Merged, Draft: v.Draft, BaseRef: v.Base.Ref, HeadSHA: v.Head.SHA,
		HeadRepo: v.Head.Repo.FullName, HeadRef: v.Head.Ref, AuthorLogin: v.User.Login, AuthorID: v.User.ID, Body: v.Body, Commits: v.Commits}, nil
}

// Commits implements GitHub.
func (c *GitHubCLI) Commits(ctx context.Context, n int) ([]PRCommit, error) {
	items, err := c.list(ctx, fmt.Sprintf("repos/%s/pulls/%d/commits?per_page=100", c.Repo, n), "")
	if err != nil {
		return nil, err
	}
	var out []PRCommit
	for _, it := range items {
		var v struct {
			SHA    string `json:"sha"`
			Commit struct {
				Author struct {
					Email string `json:"email"`
				} `json:"author"`
				Message string `json:"message"`
			} `json:"commit"`
			Parents []json.RawMessage `json:"parents"`
			Author  *struct {
				Login string `json:"login"`
				ID    int64  `json:"id"`
			} `json:"author"`
		}
		if err := json.Unmarshal(it, &v); err != nil {
			return nil, err
		}
		pc := PRCommit{SHA: v.SHA, AuthorEmail: v.Commit.Author.Email, Message: v.Commit.Message, Parents: len(v.Parents)}
		if v.Author != nil {
			pc.AuthorLogin, pc.AuthorID = v.Author.Login, v.Author.ID
		}
		out = append(out, pc)
	}
	return out, nil
}

// Comments implements GitHub.
func (c *GitHubCLI) Comments(ctx context.Context, n int) ([]Comment, error) {
	items, err := c.list(ctx, fmt.Sprintf("repos/%s/issues/%d/comments?per_page=100", c.Repo, n), "")
	if err != nil {
		return nil, err
	}
	var out []Comment
	for _, it := range items {
		var v struct {
			Body string `json:"body"`
			User struct {
				Login string `json:"login"`
			} `json:"user"`
		}
		if err := json.Unmarshal(it, &v); err != nil {
			return nil, err
		}
		out = append(out, Comment{Login: v.User.Login, Body: v.Body})
	}
	return out, nil
}

// WorkflowRuns implements GitHub.
func (c *GitHubCLI) WorkflowRuns(ctx context.Context, path, event, headSHA string) ([]Run, error) {
	if !pathRe.MatchString(path) || strings.Contains(path, "..") || !strings.HasPrefix(path, ".github/workflows/") {
		return nil, fmt.Errorf("%q is not a workflow file path", path)
	}
	if !eventRe.MatchString(event) {
		return nil, fmt.Errorf("%q is not an event name", event)
	}
	q := fmt.Sprintf("repos/%s/actions/workflows/%s/runs?per_page=100&event=%s", c.Repo, strings.TrimPrefix(path, ".github/workflows/"), event)
	if headSHA != "" {
		if !shaRe.MatchString(headSHA) {
			return nil, fmt.Errorf("%q is not a commit id", headSHA)
		}
		q += "&head_sha=" + headSHA
	}
	items, err := c.list(ctx, q, "workflow_runs")
	if err != nil {
		return nil, err
	}
	var out []Run
	for _, it := range items {
		var v struct {
			ID         int64  `json:"id"`
			Path       string `json:"path"`
			Event      string `json:"event"`
			Status     string `json:"status"`
			Conclusion string `json:"conclusion"`
			HeadSHA    string `json:"head_sha"`
			HeadBranch string `json:"head_branch"`
			HeadRepo   *struct {
				FullName string `json:"full_name"`
			} `json:"head_repository"`
			PullRequests []struct {
				Number int `json:"number"`
			} `json:"pull_requests"`
			RunNumber  int `json:"run_number"`
			RunAttempt int `json:"run_attempt"`
		}
		if err := json.Unmarshal(it, &v); err != nil {
			return nil, err
		}
		r := Run{ID: v.ID, Path: v.Path, Event: v.Event, Status: v.Status, Conclusion: v.Conclusion, HeadSHA: v.HeadSHA, HeadBranch: v.HeadBranch, RunNumber: v.RunNumber, RunAttempt: v.RunAttempt}
		if v.HeadRepo != nil {
			r.HeadRepo = v.HeadRepo.FullName
		}
		for _, p := range v.PullRequests {
			r.PullRequests = append(r.PullRequests, p.Number)
		}
		out = append(out, r)
	}
	return out, nil
}

// Jobs implements GitHub.
func (c *GitHubCLI) Jobs(ctx context.Context, runID int64) ([]Job, error) {
	items, err := c.list(ctx, fmt.Sprintf("repos/%s/actions/runs/%d/jobs?per_page=100", c.Repo, runID), "jobs")
	if err != nil {
		return nil, err
	}
	var out []Job
	for _, it := range items {
		var v struct {
			Name       string  `json:"name"`
			Conclusion *string `json:"conclusion"`
		}
		if err := json.Unmarshal(it, &v); err != nil {
			return nil, err
		}
		j := Job{Name: v.Name}
		if v.Conclusion != nil {
			j.Conclusion = *v.Conclusion
		}
		out = append(out, j)
	}
	return out, nil
}

// MainTip implements GitHub.
func (c *GitHubCLI) MainTip(ctx context.Context) (string, error) {
	b := c.Branch
	if b == "" {
		b = "main"
	}
	if !pathRe.MatchString(b) {
		return "", fmt.Errorf("%q is not a branch name", b)
	}
	var v struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := c.api(ctx, false, fmt.Sprintf("repos/%s/git/ref/heads/%s", c.Repo, b), &v); err != nil {
		return "", err
	}
	if !shaRe.MatchString(v.Object.SHA) {
		return "", fmt.Errorf("GitHub returned no commit id for %s", b)
	}
	return v.Object.SHA, nil
}

var branchRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$`)

// PullsFromHead implements GitHub: every pull request, in any state and against any base, whose head is this branch of this fork.
func (c *GitHubCLI) PullsFromHead(ctx context.Context, headRepo, headRef string) ([]int, error) {
	if !repoRe.MatchString(headRepo) {
		return nil, fmt.Errorf("%q is not owner/name", headRepo)
	}
	if !branchRe.MatchString(headRef) || strings.Contains(headRef, "..") {
		return nil, fmt.Errorf("the branch name %q is unusual and is refused", headRef)
	}
	owner := headRepo[:strings.Index(headRepo, "/")]
	items, err := c.list(ctx, fmt.Sprintf("repos/%s/pulls?state=all&per_page=100&head=%s:%s", c.Repo, owner, headRef), "")
	if err != nil {
		return nil, err
	}
	var out []int
	for _, it := range items {
		var v struct {
			Number int `json:"number"`
		}
		if err := json.Unmarshal(it, &v); err != nil {
			return nil, err
		}
		out = append(out, v.Number)
	}
	return out, nil
}
