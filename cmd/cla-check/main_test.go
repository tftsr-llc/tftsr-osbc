// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const accept = "I have read the CLA (individual, version 1.0) and I agree."

type fake struct {
	// mode models the real paging of a platform: "gitea" honours only `limit` (default 30, at most 50) and sends
	// X-Total-Count; "github" honours only `per_page` (default 30, at most 100), lists at most 250 commits and puts the
	// total in the pull request's "commits" field; "" is the generous server of the first tests (per_page=100).
	mode         string
	hideTotal    bool
	author, body string
	commits      []map[string]any
	comments     []map[string]any
	status       int
	seenAuth     []string
	hits         []string
}

func commit(sha, email, msg string, parents int) map[string]any {
	ps := make([]map[string]string, parents)
	for i := range ps {
		ps[i] = map[string]string{"sha": "p"}
	}
	return map[string]any{"sha": sha, "parents": ps, "commit": map[string]any{"message": msg, "author": map[string]string{"name": "N", "email": email}}}
}

var commentSeq int

func comment(login, body string) map[string]any {
	commentSeq++
	return map[string]any{"id": commentSeq, "user": map[string]string{"login": login}, "body": body}
}

func (f *fake) pageOf(r *http.Request, items []map[string]any) []map[string]any {
	q := r.URL.Query()
	size := 30
	switch f.mode {
	case "gitea":
		if v, err := strconv.Atoi(q.Get("limit")); err == nil && v > 0 {
			size = v
		}
		if size > 50 {
			size = 50
		}
	case "github":
		if v, err := strconv.Atoi(q.Get("per_page")); err == nil && v > 0 {
			size = v
		}
		if size > 100 {
			size = 100
		}
		if len(items) > 250 {
			items = items[:250]
		}
	default:
		size = 100
	}
	page, _ := strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}
	from := (page - 1) * size
	if from >= len(items) {
		return []map[string]any{}
	}
	to := from + size
	if to > len(items) {
		to = len(items)
	}
	return items[from:to]
}

func (f *fake) server(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.seenAuth = append(f.seenAuth, r.Header.Get("Authorization"))
		f.hits = append(f.hits, r.URL.Path+"?"+r.URL.RawQuery)
		if f.status != 0 {
			http.Error(w, "boom", f.status)
			return
		}
		switch r.URL.Path {
		case "/repos/o/r/pulls/7":
			pr := map[string]any{"user": map[string]string{"login": f.author}, "body": f.body}
			if len(f.commits) > 0 {
				pr["head"] = map[string]string{"sha": f.commits[len(f.commits)-1]["sha"].(string)}
			}
			if f.mode != "gitea" && !f.hideTotal {
				pr["commits"] = len(f.commits)
			}
			_ = json.NewEncoder(w).Encode(pr)
		case "/repos/o/r/pulls/7/commits":
			if f.mode == "gitea" && !f.hideTotal {
				w.Header().Set("X-Total-Count", strconv.Itoa(len(f.commits)))
			}
			_ = json.NewEncoder(w).Encode(f.pageOf(r, f.commits))
		case "/repos/o/r/issues/7/comments":
			if f.mode == "gitea" {
				// Gitea's issue-comments endpoint takes only `since` and `before`: it ignores page and limit and returns every comment.
				w.Header().Set("X-Total-Count", strconv.Itoa(len(f.comments)))
				_ = json.NewEncoder(w).Encode(f.comments)
				return
			}
			_ = json.NewEncoder(w).Encode(f.pageOf(r, f.comments))
		default:
			http.NotFound(w, r)
		}
	}))
}

func setup(t *testing.T, event string) (dir, evPath string) {
	t.Helper()
	dir = t.TempDir()
	for name, body := range map[string]string{"signatories.txt": "# none\n", "corporate.txt": "", "exempt.txt": "owner 1.0\n", "VERSION": "1.0\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	evPath = filepath.Join(dir, "event.json")
	if err := os.WriteFile(evPath, []byte(event), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, evPath
}

func runCheck(t *testing.T, f *fake, event string, extra ...string) (int, string, string) {
	t.Helper()
	srv := f.server(t)
	defer srv.Close()
	dir, ev := setup(t, event)
	args := append([]string{"-api", srv.URL, "-repo", "o/r", "-event", ev, "-dir", dir}, extra...)
	var out, errb bytes.Buffer
	code := run(args, func(k string) string {
		if k == "GITHUB_TOKEN" {
			return "s3cret-token"
		}
		return ""
	}, &out, &errb)
	return code, out.String(), errb.String()
}

func good() *fake {
	return &fake{author: "newbie", commits: []map[string]any{commit("abc1234567890", "n@example.org", "m\n\nSigned-off-by: N <n@example.org>", 1)},
		comments: []map[string]any{comment("newbie", accept)}}
}

const prEvent = `{"pull_request":{"number":7}}`

func TestAPassingPullRequest(t *testing.T) {
	f := good()
	code, out, errs := runCheck(t, f, prEvent)
	if code != 0 || !strings.Contains(out, "ok") {
		t.Fatalf("exit %d out %q err %q", code, out, errs)
	}
	for _, a := range f.seenAuth {
		if a != "token s3cret-token" {
			t.Errorf("Authorization header = %q", a)
		}
	}
}

func TestACommentEventUsesTheIssueNumber(t *testing.T) {
	if code, _, errs := runCheck(t, good(), `{"issue":{"number":7,"pull_request":{}}}`); code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if code, _, _ := runCheck(t, good(), `{"issue":{"number":7}}`); code != 2 {
		t.Errorf("a comment on a plain issue is not a pull request: exit %d, want 2", code)
	}
}

func TestAFailingPullRequestSaysWhatToDo(t *testing.T) {
	f := good()
	f.comments = nil
	f.commits = append(f.commits, commit("def9876543210", "n@example.org", "no sign off", 1))
	code, out, errs := runCheck(t, f, prEvent)
	all := out + errs
	if code != 1 || !strings.Contains(all, accept) || !strings.Contains(all, "def987654321") || !strings.Contains(all, "git commit --amend -s") {
		t.Fatalf("exit %d: %s", code, all)
	}
}

func TestMaintainersAreExempt(t *testing.T) {
	f := good()
	f.author = "Owner"
	f.comments, f.commits = nil, []map[string]any{commit("a1", "o@example.org", "unsigned", 1)}
	if code, _, errs := runCheck(t, f, prEvent); code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
}

func TestAnApiErrorFailsClosedAndNeverPrintsTheToken(t *testing.T) {
	f := good()
	f.status = 500
	code, out, errs := runCheck(t, f, prEvent)
	if code != 2 || strings.Contains(out+errs, "s3cret-token") {
		t.Fatalf("exit %d, output %q %q", code, out, errs)
	}
}

func TestOnlyHTTPSOrLoopbackAndNoToken(t *testing.T) {
	dir, ev := setup(t, prEvent)
	for _, api := range []string{"http://example.org/api", "ftp://x", "file:///etc/passwd", ""} {
		var out, errb bytes.Buffer
		if code := run([]string{"-api", api, "-repo", "o/r", "-event", ev, "-dir", dir}, func(string) string { return "t" }, &out, &errb); code != 2 {
			t.Errorf("api %q: exit %d, want 2", api, code)
		}
	}
	var out, errb bytes.Buffer
	if code := run([]string{"-api", "https://example.org", "-repo", "o/r", "-event", ev, "-dir", dir}, func(string) string { return "" }, &out, &errb); code != 2 {
		t.Errorf("no token: exit %d, want 2", code)
	}
	for _, repo := range []string{"", "o", "o/r/x", "../x/y", "o/r?x=1", "o/r#"} {
		if code := run([]string{"-api", "https://example.org", "-repo", repo, "-event", ev, "-dir", dir}, func(string) string { return "t" }, &out, &errb); code != 2 {
			t.Errorf("repo %q: exit %d, want 2", repo, code)
		}
	}
}

func TestBadListFilesFailClosed(t *testing.T) {
	f := good()
	srv := f.server(t)
	defer srv.Close()
	dir, ev := setup(t, prEvent)
	if err := os.WriteFile(filepath.Join(dir, "signatories.txt"), []byte("broken line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"-api", srv.URL, "-repo", "o/r", "-event", ev, "-dir", dir}, func(string) string { return "t" }, &out, &errb); code != 2 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
}

func TestPaginationIsFollowedAndBounded(t *testing.T) {
	f := good()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits = append(f.hits, r.URL.Path+"?"+r.URL.RawQuery)
		switch r.URL.Path {
		case "/repos/o/r/pulls/7":
			_ = json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"login": "newbie"}, "body": "", "commits": 1})
		case "/repos/o/r/pulls/7/commits":
			_ = json.NewEncoder(w).Encode([]map[string]any{commit("abc1234567890", "n@example.org", "m\n\nSigned-off-by: N <n@example.org>", 1)})
		case "/repos/o/r/issues/7/comments":
			// every page is full and carries only noise: the acceptance never appears. The loop must stop by itself.
			var page []map[string]any
			for i := 0; i < 100; i++ {
				page = append(page, comment("someone", fmt.Sprint("noise ", i)))
			}
			_ = json.NewEncoder(w).Encode(page)
		}
	}))
	defer srv.Close()
	dir, ev := setup(t, prEvent)
	var out, errb bytes.Buffer
	code := run([]string{"-api", srv.URL, "-repo", "o/r", "-event", ev, "-dir", dir}, func(string) string { return "t" }, &out, &errb)
	if code != 2 || !strings.Contains(errb.String(), "too long") {
		t.Fatalf("an endless list must fail closed (exit 2), got %d: %s", code, errb.String())
	}
	if len(f.hits) > 40 {
		t.Errorf("%d requests: pagination is not bounded", len(f.hits))
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the redirect target was contacted with Authorization %q", r.Header.Get("Authorization"))
	}))
	defer evil.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+"/x", http.StatusFound)
	}))
	defer srv.Close()
	dir, ev := setup(t, prEvent)
	var out, errb bytes.Buffer
	if code := run([]string{"-api", srv.URL, "-repo", "o/r", "-event", ev, "-dir", dir}, func(string) string { return "t" }, &out, &errb); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}

func TestThePullRequestNumberCanBeGivenOnTheCommandLine(t *testing.T) {
	f := good()
	srv := f.server(t)
	defer srv.Close()
	dir, _ := setup(t, "not json")
	var out, errb bytes.Buffer
	if code := run([]string{"-api", srv.URL, "-repo", "o/r", "-pr", "7", "-dir", dir}, func(string) string { return "t" }, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if code := run([]string{"-api", srv.URL, "-repo", "o/r", "-pr", "-3", "-dir", dir}, func(string) string { return "t" }, &out, &errb); code != 2 {
		t.Errorf("a negative number: exit %d", code)
	}
}

func manyCommits(n, unsigned int) []map[string]any {
	var out []map[string]any
	for i := 0; i < n; i++ {
		msg := "change\n\nSigned-off-by: N <n@example.org>"
		if i == unsigned {
			msg = "an unsigned change"
		}
		out = append(out, commit(fmt.Sprintf("%012d%028d", i, 0), "n@example.org", msg, 1))
	}
	return out
}

func TestAnUnsignedCommitBeyondTheFirstPageIsFoundOnBothPlatforms(t *testing.T) {
	for _, mode := range []string{"gitea", "github"} {
		f := good()
		f.mode = mode
		f.commits = manyCommits(120, 100) // the unsigned one is past the default page of 30 and past 100
		code, _, errs := runCheck(t, f, prEvent)
		if code != 1 || !strings.Contains(errs, fmt.Sprintf("%012d", 100)) {
			t.Errorf("%s: exit %d, want 1 naming commit 100: %s", mode, code, errs)
		}
	}
}

func TestAPlatformThatIgnoresOurPageSizeIsDetectedNotTrusted(t *testing.T) {
	f := good()
	f.mode = "gitea"
	f.commits = manyCommits(120, 110)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// a server that ignores limit and per_page and serves 30 whatever is asked, but states the true total
		switch r.URL.Path {
		case "/repos/o/r/pulls/7":
			_ = json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"login": "newbie"}, "body": accept})
		case "/repos/o/r/pulls/7/commits":
			w.Header().Set("X-Total-Count", "120")
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			if page < 1 {
				page = 1
			}
			from := (page - 1) * 30
			to := from + 30
			if to > 120 {
				to = 120
			}
			_ = json.NewEncoder(w).Encode(f.commits[from:to])
		default:
			_, _ = w.Write([]byte("[]"))
		}
	}))
	defer srv.Close()
	dir, ev := setup(t, prEvent)
	var out, errb bytes.Buffer
	code := run([]string{"-api", srv.URL, "-repo", "o/r", "-event", ev, "-dir", dir}, func(string) string { return "t" }, &out, &errb)
	if code == 0 {
		t.Fatalf("a server that serves short pages must never make an unsigned commit pass: %s", errb.String())
	}
}

func TestAnIncompleteListFailsClosed(t *testing.T) {
	f := good()
	f.mode = "github"
	f.commits = manyCommits(300, -1)
	if code, _, errs := runCheck(t, f, prEvent); code != 2 || !strings.Contains(errs, "250") {
		t.Errorf("300 commits is more than the API lists: exit %d, %s", code, errs)
	}
	f = good()
	f.hideTotal = true
	if code, _, errs := runCheck(t, f, prEvent); code != 2 || !strings.Contains(errs, "number of commits") {
		t.Errorf("no authoritative total: exit %d, %s", code, errs)
	}
}

func TestAGiteaPullRequestWithManyCommentsStillPasses(t *testing.T) {
	f := good()
	f.mode = "gitea"
	f.comments = nil
	for i := 0; i < 130; i++ {
		f.comments = append(f.comments, comment("someone", fmt.Sprint("chatter ", i)))
	}
	f.comments = append(f.comments, comment("newbie", accept))
	if code, _, errs := runCheck(t, f, prEvent); code != 0 {
		t.Fatalf("a busy pull request must not fail because Gitea does not page comments: exit %d: %s", code, errs)
	}
}

func TestTheRunIsTiedToTheHeadItWasTriggeredFor(t *testing.T) {
	f := good()
	head := f.commits[len(f.commits)-1]["sha"].(string)
	if code, _, errs := runCheck(t, f, prEvent, "-head-sha", head); code != 0 {
		t.Fatalf("matching head: exit %d: %s", code, errs)
	}
	if code, _, errs := runCheck(t, f, prEvent, "-head-sha", strings.Repeat("e", 40)); code != 2 || !strings.Contains(errs, "changed") {
		t.Errorf("a pull request that moved since the run started must fail closed: exit %d: %s", code, errs)
	}
}

func TestADuplicatedCommitCannotHideAMissingOne(t *testing.T) {
	f := good()
	f.commits = []map[string]any{
		commit("1111111111111111111111111111111111111111", "n@example.org", "a\n\nSigned-off-by: N <n@example.org>", 1),
		commit("1111111111111111111111111111111111111111", "n@example.org", "a\n\nSigned-off-by: N <n@example.org>", 1),
	}
	if code, _, errs := runCheck(t, f, prEvent); code != 2 || !strings.Contains(errs, "distinct") {
		t.Errorf("a repeated commit must fail closed: exit %d: %s", code, errs)
	}
}

func TestAnEmptyHeadShaIsRefusedNotIgnored(t *testing.T) {
	if code, _, errs := runCheck(t, good(), prEvent, "-head-sha", ""); code != 2 || !strings.Contains(errs, "empty") {
		t.Errorf("exit %d: %s", code, errs)
	}
}
