// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func giteaServer(t *testing.T, h http.HandlerFunc) (*GiteaAPI, *httptest.Server) {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return &GiteaAPI{BaseURL: ts.URL, Token: "secret-token", Repo: "sarman/tftsr-osbc-import"}, ts
}

func TestGiteaAPIReadsBranchesAndSendsTheTokenInAHeaderOnly(t *testing.T) {
	var gotAuth, gotQuery string
	api, _ := giteaServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotQuery = r.Header.Get("Authorization"), r.URL.RawQuery
		switch r.URL.Path {
		case "/api/v1/repos/sarman/tftsr-osbc-import/branches/main":
			_, _ = io.WriteString(w, `{"name":"main","commit":{"id":"`+mainSHA+`"}}`)
		default:
			http.NotFound(w, r)
		}
	})
	sha, ok, err := api.BranchSHA(context.Background(), "main")
	if err != nil || !ok || sha != mainSHA {
		t.Fatalf("%q %v %v", sha, ok, err)
	}
	if gotAuth != "token secret-token" || strings.Contains(gotQuery, "secret") {
		t.Errorf("the token must travel in the Authorization header only: %q %q", gotAuth, gotQuery)
	}
	if _, ok, err := api.BranchSHA(context.Background(), "gh-pr-9"); err != nil || ok {
		t.Errorf("a missing branch is (false, nil): %v %v", ok, err)
	}
}

func TestGiteaAPICreatesAndFindsPullRequests(t *testing.T) {
	var posted map[string]string
	api, _ := giteaServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls"):
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &posted)
			_, _ = io.WriteString(w, `{"number":4,"html_url":"https://staging.example/sarman/x/pulls/4"}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls"):
			_, _ = io.WriteString(w, `[{"number":3,"head":{"ref":"gh-pr-7","repo":{"full_name":"sarman/tftsr-osbc-import"}},"base":{"ref":"main"}},{"number":2,"head":{"ref":"other","repo":{"full_name":"sarman/tftsr-osbc-import"}},"base":{"ref":"main"}}]`)
		case r.Method == http.MethodPatch:
			_, _ = io.WriteString(w, `{"number":3,"html_url":"https://staging.example/sarman/x/pulls/3"}`)
		default:
			http.NotFound(w, r)
		}
	})
	url, err := api.CreatePull(context.Background(), "T", "B", "gh-pr-7", "main")
	if err != nil || !strings.HasSuffix(url, "/pulls/4") || posted["head"] != "gh-pr-7" || posted["base"] != "main" || posted["title"] != "T" {
		t.Fatalf("%q %v %v", url, err, posted)
	}
	n, ok, err := api.FindOpenPull(context.Background(), "gh-pr-7")
	if err != nil || !ok || n != 3 {
		t.Errorf("%d %v %v", n, ok, err)
	}
	if _, ok, _ := api.FindOpenPull(context.Background(), "gh-pr-99"); ok {
		t.Error("found a pull request that is not there")
	}
	if url, err := api.UpdatePull(context.Background(), 3, "T", "B"); err != nil || !strings.HasSuffix(url, "/pulls/3") {
		t.Errorf("%q %v", url, err)
	}
}

func TestGiteaAPIRefusesUnsafeSetupsAndInputs(t *testing.T) {
	for name, a := range map[string]*GiteaAPI{
		"plain http to a remote host":  {BaseURL: "http://gitea.example", Token: "t", Repo: "o/r"},
		"no token":                     {BaseURL: "https://gitea.example", Token: "", Repo: "o/r"},
		"a bad repo":                   {BaseURL: "https://gitea.example", Token: "t", Repo: "o/r/x"},
		"an https address with a user": {BaseURL: "https://" + "u:" + "x" + "@gitea.example", Token: "t", Repo: "o/r"}, //nolint:gosec // a deliberately bad address
	} {
		if _, _, err := a.BranchSHA(context.Background(), "main"); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	api, _ := giteaServer(t, func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	for _, b := range []string{"", "../x", "a b", "x?y=1", "-x"} {
		if _, _, err := api.BranchSHA(context.Background(), b); err == nil {
			t.Errorf("branch %q was accepted", b)
		}
	}
}

func TestGiteaAPIDoesNotFollowRedirectsAndFailsOnErrors(t *testing.T) {
	api, _ := giteaServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/steal", http.StatusFound)
	})
	if _, _, err := api.BranchSHA(context.Background(), "main"); err == nil {
		t.Error("a redirect must be an error (the token would follow it)")
	}
	api2, _ := giteaServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	api2.RetryDelay = time.Millisecond
	if _, _, err := api2.BranchSHA(context.Background(), "main"); err == nil {
		t.Error("a server error was treated as a missing branch")
	}
	api3, _ := giteaServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, strings.Repeat("x", 9<<20)) })
	if _, _, err := api3.BranchSHA(context.Background(), "main"); err == nil {
		t.Error("an oversized response was accepted")
	}
}

func TestAReadIsRetriedAfterATransientServerError(t *testing.T) {
	calls := 0
	api, _ := giteaServer(t, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if calls < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, `{"commit":{"id":"`+mainSHA+`"}}`)
	})
	api.RetryDelay = time.Millisecond
	if sha, ok, err := api.BranchSHA(context.Background(), "main"); err != nil || !ok || sha != mainSHA || calls != 3 {
		t.Fatalf("%q %v %v after %d calls", sha, ok, err, calls)
	}
	always := 0
	api2, _ := giteaServer(t, func(w http.ResponseWriter, _ *http.Request) { always++; w.WriteHeader(http.StatusBadGateway) })
	api2.RetryDelay = time.Millisecond
	if _, _, err := api2.BranchSHA(context.Background(), "main"); err == nil || always != 4 {
		t.Errorf("a persistent failure must end as an error after a bounded number of tries: %v after %d", err, always)
	}
}

func TestAWriteIsNeverRetried(t *testing.T) {
	calls := 0
	api, _ := giteaServer(t, func(w http.ResponseWriter, _ *http.Request) { calls++; w.WriteHeader(http.StatusInternalServerError) })
	api.RetryDelay = time.Millisecond
	if _, err := api.CreatePull(context.Background(), "t", "b", "gh-pr-7", "main"); err == nil || calls != 1 {
		t.Errorf("a failed write must not be repeated (it could create two pull requests): %v after %d calls", err, calls)
	}
}

func TestFindOpenPullIgnoresAForkOrAnotherBase(t *testing.T) {
	api, _ := giteaServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `[
			{"number":5,"head":{"ref":"gh-pr-7","repo":{"full_name":"someone/fork"}},"base":{"ref":"main"}},
			{"number":6,"head":{"ref":"gh-pr-7","repo":{"full_name":"sarman/tftsr-osbc-import"}},"base":{"ref":"release"}},
			{"number":7,"head":{"ref":"gh-pr-7","repo":null},"base":{"ref":"main"}}]`)
	})
	if n, ok, err := api.FindOpenPull(context.Background(), "gh-pr-7"); err != nil || ok {
		t.Errorf("a pull request from a fork, into another base, or from a deleted repository is not ours: %d %v %v", n, ok, err)
	}
}

func TestFindOpenPullReadsMoreThanOnePage(t *testing.T) {
	pages := 0
	api, _ := giteaServer(t, func(w http.ResponseWriter, r *http.Request) {
		pages++
		if r.URL.Query().Get("page") != "1" {
			_, _ = io.WriteString(w, `[{"number":99,"head":{"ref":"gh-pr-7","repo":{"full_name":"sarman/tftsr-osbc-import"}},"base":{"ref":"main"}}]`)
			return
		}
		var b strings.Builder
		b.WriteString("[")
		for i := 1; i <= 50; i++ {
			if i > 1 {
				b.WriteString(",")
			}
			b.WriteString(`{"number":` + strings.Repeat("1", 1) + `,"head":{"ref":"x","repo":{"full_name":"sarman/tftsr-osbc-import"}},"base":{"ref":"main"}}`)
		}
		b.WriteString("]")
		_, _ = io.WriteString(w, b.String())
	})
	if n, ok, err := api.FindOpenPull(context.Background(), "gh-pr-7"); err != nil || !ok || n != 99 || pages != 2 {
		t.Errorf("the second page must be read: %d %v %v after %d pages", n, ok, err, pages)
	}
}

func TestCheckRefusesAnUnsafeStagingRepository(t *testing.T) {
	respond := func(body string) *GiteaAPI {
		api, _ := giteaServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) })
		return api
	}
	good := `{"full_name":"sarman/tftsr-osbc-import","private":true,"has_actions":false,"permissions":{"admin":false,"push":true,"pull":true}}`
	if err := respond(good).Check(context.Background()); err != nil {
		t.Fatalf("a proper staging repository: %v", err)
	}
	for name, body := range map[string]string{ //nolint:gosec // JSON fixtures, not credentials
		"another repository":  `{"full_name":"sarman/tftsr-osbc","private":true,"has_actions":false,"permissions":{"admin":false}}`,
		"a public repository": `{"full_name":"sarman/tftsr-osbc-import","private":false,"has_actions":false,"permissions":{"admin":false}}`,
		"actions enabled":     `{"full_name":"sarman/tftsr-osbc-import","private":true,"has_actions":true,"permissions":{"admin":false}}`,
		"an admin token":      `{"full_name":"sarman/tftsr-osbc-import","private":true,"has_actions":false,"permissions":{"admin":true}}`,
	} {
		if err := respond(body).Check(context.Background()); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	notFound, _ := giteaServer(t, func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	if err := notFound.Check(context.Background()); err == nil {
		t.Error("a repository the token cannot see was accepted")
	}
}

// A redirect target must never be contacted: the token would travel with the request.
func TestRedirectsAreNotFollowedAtAll(t *testing.T) {
	hits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = io.WriteString(w, `{"commit":{"id":"`+mainSHA+`"}}`)
	}))
	t.Cleanup(target.Close)
	api, _ := giteaServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
	})
	if _, _, err := api.BranchSHA(context.Background(), "main"); err == nil || hits != 0 {
		t.Errorf("the redirect target was contacted %d times (err %v)", hits, err)
	}
}

func TestAnOversizedButWellFormedResponseIsRefused(t *testing.T) {
	api, _ := giteaServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"commit":{"id":"`+mainSHA+`"},"pad":"`+strings.Repeat("x", 9<<20)+`"}`)
	})
	if _, _, err := api.BranchSHA(context.Background(), "main"); err == nil {
		t.Error("a response over the size limit was accepted")
	}
}
