// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var branchNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,60}$`)

const maxGiteaResponse = 8 << 20

// GiteaAPI is the part of Gitea's REST API the import needs, for ONE repository (the staging repository), with a token
// that can reach nothing else. The token travels in a header only; redirects are never followed (the token would follow
// them); the address must be https, or a loopback address in tests.
type GiteaAPI struct {
	BaseURL string // the Gitea address without /api/v1
	Token   string
	Repo    string // owner/name of the staging repository
	HTTP    *http.Client
	// RetryDelay is the pause between tries of a failed READ (default one second); writes are never retried.
	RetryDelay time.Duration
}

func (g *GiteaAPI) client() (*http.Client, error) {
	u, err := url.Parse(g.BaseURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("the Gitea address %q is not usable", g.BaseURL)
	}
	loopback := false
	if host, _, err := net.SplitHostPort(u.Host); err == nil {
		loopback = host == "127.0.0.1" || host == "::1" || host == "localhost"
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback) {
		return nil, errors.New("the Gitea address must be https (http is allowed for loopback only): the token travels with every request")
	}
	if g.Token == "" {
		return nil, errors.New("no Gitea token")
	}
	if !repoRe.MatchString(g.Repo) {
		return nil, fmt.Errorf("the repository %q is not owner/name", g.Repo)
	}
	if g.HTTP != nil {
		return g.HTTP, nil
	}
	return &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// do sends one request. status is returned so callers can treat 404 as "not there"; every other non-2xx is an error.
func (g *GiteaAPI) do(ctx context.Context, method, path string, in, out any) (int, error) {
	c, err := g.client()
	if err != nil {
		return 0, err
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(g.BaseURL, "/")+"/api/v1/repos/"+g.Repo+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "token "+g.Token)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	var resp *http.Response
	tries := 1
	if method == http.MethodGet {
		tries = 4 // reads are safe to repeat: Gitea answers a transient 5xx right after a push into an empty repository
	}
	delay := g.RetryDelay
	if delay == 0 {
		delay = time.Second
	}
	for i := 0; i < tries; i++ {
		resp, err = c.Do(req)
		if err == nil && resp.StatusCode < 500 {
			break
		}
		if i < tries-1 {
			if err == nil {
				_ = resp.Body.Close()
			}
			select {
			case <-ctx.Done():
				return 0, ctx.Err()
			case <-time.After(delay):
			}
		}
	}
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxGiteaResponse+1))
	if err != nil {
		return resp.StatusCode, err
	}
	if len(raw) > maxGiteaResponse {
		return resp.StatusCode, errors.New("the response is too large")
	}
	if resp.StatusCode == http.StatusNotFound {
		return resp.StatusCode, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, fmt.Errorf("Gitea answered %d for %s %s", resp.StatusCode, method, strings.SplitN(path, "?", 2)[0]) //nolint:staticcheck // a proper noun
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

// Check refuses unless the repository is a staging repository: it must be the configured one, private, with Actions off (nothing in it
// may run on a runner), and this identity must not be able to administer it (it is a collaborator with write access only).
func (g *GiteaAPI) Check(ctx context.Context) error {
	var v struct {
		FullName    string `json:"full_name"`
		Private     bool   `json:"private"`
		HasActions  bool   `json:"has_actions"`
		Permissions struct {
			Admin bool `json:"admin"`
		} `json:"permissions"`
	}
	status, err := g.do(ctx, http.MethodGet, "", nil, &v)
	if err != nil {
		return err
	}
	switch {
	case status == http.StatusNotFound:
		return errors.New("the staging repository was not found with this token")
	case !strings.EqualFold(v.FullName, g.Repo):
		return fmt.Errorf("the repository answers as %q, not %q", v.FullName, g.Repo)
	case !v.Private:
		return errors.New("the staging repository is not private")
	case v.HasActions:
		return errors.New("the staging repository has Actions enabled: a pushed branch could run on a runner")
	case v.Permissions.Admin:
		return errors.New("this token can administer the staging repository: it must be a write-only collaborator")
	}
	return nil
}

// BranchSHA returns the commit a branch points at; ok is false when the branch does not exist.
func (g *GiteaAPI) BranchSHA(ctx context.Context, branch string) (string, bool, error) {
	if !branchNameRe.MatchString(branch) {
		return "", false, fmt.Errorf("%q is not a branch name", branch)
	}
	var v struct {
		Commit struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	status, err := g.do(ctx, http.MethodGet, "/branches/"+branch, nil, &v)
	if err != nil {
		return "", false, err
	}
	if status == http.StatusNotFound {
		return "", false, nil
	}
	if !shaRe.MatchString(v.Commit.ID) {
		return "", false, errors.New("Gitea returned no commit id for the branch") //nolint:staticcheck // a proper noun
	}
	return strings.ToLower(v.Commit.ID), true, nil
}

// FindOpenPull finds the open pull request whose head is the branch.
func (g *GiteaAPI) FindOpenPull(ctx context.Context, head string) (int, bool, error) {
	if !branchNameRe.MatchString(head) {
		return 0, false, fmt.Errorf("%q is not a branch name", head)
	}
	for page := 1; page <= 5; page++ {
		var v []struct {
			Number int `json:"number"`
			Head   struct {
				Ref  string `json:"ref"`
				Repo *struct {
					FullName string `json:"full_name"`
				} `json:"repo"`
			} `json:"head"`
			Base struct {
				Ref string `json:"ref"`
			} `json:"base"`
		}
		if _, err := g.do(ctx, http.MethodGet, fmt.Sprintf("/pulls?state=open&limit=50&page=%d", page), nil, &v); err != nil {
			return 0, false, err
		}
		for _, p := range v {
			// Only this repository's own branch into main: a pull request from someone's fork that happens to use the name does not count.
			if p.Head.Ref == head && p.Base.Ref == "main" && p.Head.Repo != nil && strings.EqualFold(p.Head.Repo.FullName, g.Repo) {
				return p.Number, true, nil
			}
		}
		if len(v) < 50 {
			break
		}
	}
	return 0, false, nil
}

// CreatePull opens a pull request in the repository from head into base and returns its address.
func (g *GiteaAPI) CreatePull(ctx context.Context, title, body, head, base string) (string, error) {
	if !branchNameRe.MatchString(head) || !branchNameRe.MatchString(base) {
		return "", errors.New("unusual branch name")
	}
	var v struct {
		URL string `json:"html_url"`
	}
	if _, err := g.do(ctx, http.MethodPost, "/pulls", map[string]string{"title": title, "body": body, "head": head, "base": base}, &v); err != nil {
		return "", err
	}
	return v.URL, nil
}

// UpdatePull replaces the title and body of an open pull request.
func (g *GiteaAPI) UpdatePull(ctx context.Context, n int, title, body string) (string, error) {
	if n <= 0 {
		return "", errors.New("not a pull request number")
	}
	var v struct {
		URL string `json:"html_url"`
	}
	if _, err := g.do(ctx, http.MethodPatch, fmt.Sprintf("/pulls/%d", n), map[string]string{"title": title, "body": body}, &v); err != nil {
		return "", err
	}
	return v.URL, nil
}
