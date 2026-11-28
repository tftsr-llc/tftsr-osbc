// SPDX-License-Identifier: AGPL-3.0-only

// Command cla-check is the contributor check run by CI on every pull request: the author has accepted the Contributor
// License Agreement and every commit is signed off. It reads the pull request from the Gitea or GitHub API (both
// answer these endpoints with the same shapes), applies internal/clacheck and exits 0 (ok), 1 (a problem the
// contributor can fix) or 2 (it could not decide: the check fails closed).
//
//	cla-check -api https://host/api/v1 -repo owner/name -event "$GITHUB_EVENT_PATH"
//
// CI must run the copy of this tool and of the lists in cla/ from the pull request's TARGET branch, never the pull
// request's own copy, or a pull request could change the rules that judge it (see .gitea/workflows/cla.yml).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gogs.tftsr.com/sarman/tftsr-osbc/internal/clacheck"
)

const (
	// pageSize is sent as both `limit` (Gitea, at most 50) and `per_page` (GitHub, at most 100): the platforms use
	// different parameters and silently ignore the other's, so a size both honour is sent under both names.
	pageSize = 50
	maxPages = 12
	// maxListed is the most commits we accept: GitHub lists at most 250 commits of a pull request, so a larger one
	// cannot be checked completely and fails closed.
	maxListed   = 250
	maxResponse = 8 << 20
	callTimeout = 60 * time.Second
	credEnvName = "GITHUB_TOKEN" //nolint:gosec // the name of an environment variable, not a credential
)

var repoRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`)

// say writes a line to w; a failure to write a message has nowhere to be reported.
func say(w io.Writer, format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }

// safeText makes untrusted text printable on one line (it ends up in CI logs).
func safeText(s string) string {
	q := fmt.Sprintf("%q", s)
	return strings.ReplaceAll(q[1:len(q)-1], "::", ":\\:")
}

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cla-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	api := fs.String("api", getenv("GITHUB_API_URL"), "API base URL, for example https://host/api/v1 (https, or loopback for tests)")
	repo := fs.String("repo", getenv("GITHUB_REPOSITORY"), "owner/name")
	event := fs.String("event", getenv("GITHUB_EVENT_PATH"), "path of the CI event payload (JSON)")
	prFlag := fs.Int("pr", 0, "pull request number (default: from the event file)")
	headSHA := fs.String("head-sha", "", "the head commit the CI run was triggered for: the check fails if the pull request has moved on")
	dir := fs.String("dir", "cla", "directory with signatories.txt, corporate.txt, exempt.txt and VERSION")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fail := func(format string, a ...any) int {
		say(stderr, "cla-check: "+format+"\n", a...)
		return 2
	}
	token := getenv(credEnvName)
	if token == "" {
		return fail("no %s in the environment", credEnvName)
	}
	base, err := checkAPI(*api)
	if err != nil {
		return fail("%v", err)
	}
	if !repoRe.MatchString(*repo) {
		return fail("the repository %q is not owner/name", *repo)
	}
	number := *prFlag
	if number == 0 {
		if number, err = prNumber(*event); err != nil {
			return fail("%v", err)
		}
	}
	if number < 1 {
		return fail("bad pull request number %d", number)
	}
	in, err := loadLists(*dir)
	if err != nil {
		return fail("%v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	c := &client{base: base, token: token, http: &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	var pr struct {
		User struct {
			Login string `json:"login"`
		} `json:"user"`
		Body    string `json:"body"`
		Commits int    `json:"commits"` // GitHub; Gitea does not send it
		Head    struct {
			SHA string `json:"sha"`
		} `json:"head"`
	}
	prPath := fmt.Sprintf("/repos/%s/pulls/%d", *repo, number)
	if err := c.get(ctx, prPath, &pr); err != nil {
		return fail("%v", err)
	}
	if pr.User.Login == "" {
		return fail("the pull request has no author")
	}
	in.Author, in.Body = pr.User.Login, pr.Body
	headGiven := false
	fs.Visit(func(f *flag.Flag) { headGiven = headGiven || f.Name == "head-sha" })
	if headGiven && *headSHA == "" {
		return fail("-head-sha was given but is empty: the event carries no head commit, so the run cannot be tied to one")
	}
	if headGiven && !strings.EqualFold(*headSHA, pr.Head.SHA) {
		return fail("the pull request has changed since this run started (head is now %q, the run was for %q): the run for the newer commit judges it", safeText(pr.Head.SHA), safeText(*headSHA))
	}

	var commits []apiCommit
	headerTotal := -1
	if err := c.pages(ctx, prPath+"/commits", func(raw json.RawMessage, h http.Header) (int, error) {
		if headerTotal < 0 {
			if v, err := strconv.Atoi(h.Get("X-Total-Count")); err == nil && v >= 0 {
				headerTotal = v
			}
		}
		var page []apiCommit
		if err := json.Unmarshal(raw, &page); err != nil {
			return 0, err
		}
		commits = append(commits, page...)
		return len(page), nil
	}); err != nil {
		return fail("%v", err)
	}
	// The list must be complete, and "complete" is decided by the platform's own count, never by a page being short:
	// a server that ignores our page size would otherwise hide every commit after its first page.
	total := pr.Commits
	if total <= 0 {
		total = headerTotal
	}
	switch {
	case total <= 0:
		return fail("cannot learn the number of commits of the pull request from the API (no commits count, no X-Total-Count), so the list cannot be checked for completeness")
	case total > maxListed:
		return fail("the pull request has %d commits; the API lists at most %d, so it cannot be checked: split it", total, maxListed)
	case len(commits) != total:
		return fail("fetched %d of %d commits: the list is incomplete", len(commits), total)
	}
	seen := map[string]bool{}
	for _, k := range commits {
		seen[strings.ToLower(k.SHA)] = true
	}
	if len(seen) != len(commits) {
		return fail("the commit list repeats a commit (%d distinct of %d): it may have changed while it was being read; run again", len(seen), len(commits))
	}
	if pr.Head.SHA != "" && !seen[strings.ToLower(pr.Head.SHA)] {
		return fail("the head commit %q is not in the commit list: the pull request changed while it was being read; run again", safeText(pr.Head.SHA))
	}
	for _, k := range commits {
		in.Commits = append(in.Commits, clacheck.Commit{SHA: k.SHA, AuthorEmail: k.Commit.Author.Email, Message: k.Commit.Message, Parents: len(k.Parents)})
	}
	// Gitea's issue-comments endpoint takes no page parameters and returns every comment on each request, so a page counts only for the comments
	// not seen before (by id): a repeated page then ends the walk instead of looping until the page limit.
	seenComment := map[int64]bool{}
	if err := c.pages(ctx, fmt.Sprintf("/repos/%s/issues/%d/comments", *repo, number), func(raw json.RawMessage, _ http.Header) (int, error) {
		var page []struct {
			ID   int64 `json:"id"`
			User struct {
				Login string `json:"login"`
			} `json:"user"`
			Body string `json:"body"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return 0, err
		}
		fresh := 0
		for _, cm := range page {
			if cm.ID != 0 && seenComment[cm.ID] {
				continue
			}
			seenComment[cm.ID] = true
			fresh++
			in.Comments = append(in.Comments, clacheck.Comment{Login: cm.User.Login, Body: cm.Body})
		}
		return fresh, nil
	}); err != nil {
		return fail("%v", err)
	}

	res := clacheck.Check(in)
	if res.OK {
		say(stdout, "cla-check: ok (author %s, %d commits)\n", in.Author, len(in.Commits))
		return 0
	}
	say(stderr, "cla-check: the contributor paperwork is not complete:\n")
	for _, p := range res.Problems {
		say(stderr, "  - %s\n", p)
	}
	return 1
}

// checkAPI accepts an https URL, or http only for a loopback host (the tests), and returns it without a trailing slash.
func checkAPI(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("the API address %q is not usable", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
			return "", fmt.Errorf("the API address must be https (http is allowed for loopback only)")
		}
	default:
		return "", fmt.Errorf("the API address %q must be https", raw)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// prNumber reads the pull request number from a pull request event file (the workflows pass -pr explicitly; this is the fallback).
func prNumber(path string) (int, error) {
	if path == "" {
		return 0, errors.New("no event file (GITHUB_EVENT_PATH or -event)")
	}
	f, err := os.Open(path) //nolint:gosec // the CI-provided event payload
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	var ev struct {
		PullRequest *struct {
			Number int `json:"number"`
		} `json:"pull_request"`
		Issue *struct {
			Number      int `json:"number"`
			PullRequest any `json:"pull_request"`
		} `json:"issue"`
	}
	if err := json.NewDecoder(io.LimitReader(f, maxResponse)).Decode(&ev); err != nil {
		return 0, fmt.Errorf("the event file: %w", err)
	}
	switch {
	case ev.PullRequest != nil && ev.PullRequest.Number > 0:
		return ev.PullRequest.Number, nil
	case ev.Issue != nil && ev.Issue.PullRequest != nil && ev.Issue.Number > 0:
		return ev.Issue.Number, nil
	}
	return 0, errors.New("the event is not about a pull request")
}

func loadLists(dir string) (clacheck.Input, error) {
	var in clacheck.Input
	read := func(name string) (map[string]string, error) {
		f, err := os.Open(filepath.Join(dir, name)) //nolint:gosec // the lists of the trusted branch
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		m, err := clacheck.ParseList(f)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return m, nil
	}
	var err error
	if in.Signatories, err = read("signatories.txt"); err != nil {
		return in, err
	}
	corp, err := read("corporate.txt")
	if err != nil {
		return in, err
	}
	ex, err := read("exempt.txt")
	if err != nil {
		return in, err
	}
	in.Corporate, in.Exempt = map[string]bool{}, map[string]bool{}
	for k := range corp {
		in.Corporate[k] = true
	}
	for k := range ex {
		in.Exempt[k] = true
	}
	// VERSION is shared by the platforms (cla/VERSION); a list directory may carry its own copy (tests do).
	v, err := os.ReadFile(filepath.Join(dir, "VERSION")) //nolint:gosec // the lists of the trusted branch
	if err != nil {
		if v, err = os.ReadFile(filepath.Join(dir, "..", "VERSION")); err != nil { //nolint:gosec // the lists of the trusted branch
			return in, err
		}
	}
	in.Version = strings.TrimSpace(string(v))
	if in.Version == "" {
		return in, errors.New("cla/VERSION is empty")
	}
	return in, nil
}

// apiCommit is the part of a commit that Gitea and GitHub both return from .../pulls/N/commits.
type apiCommit struct {
	SHA     string `json:"sha"`
	Parents []any  `json:"parents"`
	Commit  struct {
		Message string `json:"message"`
		Author  struct {
			Email string `json:"email"`
		} `json:"author"`
	} `json:"commit"`
}

type client struct {
	base, token string
	http        *http.Client
}

func (c *client) get(ctx context.Context, path string, out any) error {
	raw, err := c.getRaw(ctx, path)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

func (c *client) getRaw(ctx context.Context, path string) ([]byte, error) {
	raw, _, err := c.getRawH(ctx, path)
	return raw, err
}

func (c *client) getRawH(ctx context.Context, path string) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "token "+c.token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("GET %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("GET %s: HTTP %d", path, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, nil, err
	}
	if len(raw) > maxResponse {
		return nil, nil, fmt.Errorf("GET %s: the answer is larger than %d bytes", path, maxResponse)
	}
	return raw, resp.Header, nil
}

// pages walks ?page=1.. calling take with each page and its headers until a page comes back shorter than the size we asked
// for. It fails when maxPages is used up: a list that long is never silently cut off.
func (c *client) pages(ctx context.Context, path string, take func(json.RawMessage, http.Header) (int, error)) error {
	for page := 1; page <= maxPages; page++ {
		raw, h, err := c.getRawH(ctx, fmt.Sprintf("%s?limit=%d&per_page=%d&page=%d", path, pageSize, pageSize, page))
		if err != nil {
			return err
		}
		n, err := take(raw, h)
		if err != nil {
			return fmt.Errorf("GET %s: %w", path, err)
		}
		if n < pageSize {
			return nil
		}
	}
	return fmt.Errorf("GET %s: more than %d pages: the list is too long to check", path, maxPages)
}
