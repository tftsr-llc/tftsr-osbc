// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

func get(t *testing.T, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	Handler().ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), method, path, nil))
	return w
}

func TestTheShellAndItsFilesAreServedWithTheirTypes(t *testing.T) {
	for path, ct := range map[string]string{
		"/":                             "text/html; charset=utf-8",
		"/ui/app.js":                    "text/javascript; charset=utf-8",
		"/ui/lib.js":                    "text/javascript; charset=utf-8",
		"/ui/dom.js":                    "text/javascript; charset=utf-8",
		"/ui/keys.js":                   "text/javascript; charset=utf-8",
		"/ui/admin.js":                  "text/javascript; charset=utf-8",
		"/ui/ops.js":                    "text/javascript; charset=utf-8",
		"/ui/support.js":                "text/javascript; charset=utf-8",
		"/ui/overview.js":               "text/javascript; charset=utf-8",
		"/ui/preview.js":                "text/javascript; charset=utf-8",
		"/ui/metrics.js":                "text/javascript; charset=utf-8",
		"/ui/config.js":                 "text/javascript; charset=utf-8",
		"/ui/search.js":                 "text/javascript; charset=utf-8",
		"/ui/app.css":                   "text/css; charset=utf-8",
		"/ui/logo-horizontal.svg":       "image/svg+xml",
		"/ui/logo-icon.svg":             "image/svg+xml",
		"/ui/logo-horizontal-light.svg": "image/svg+xml",
	} {
		w := get(t, http.MethodGet, path)
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != ct || w.Body.Len() == 0 {
			t.Errorf("%s: %d %q %d bytes", path, w.Code, w.Header().Get("Content-Type"), w.Body.Len())
		}
	}
	if w := get(t, http.MethodHead, "/"); w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Errorf("HEAD: %d %d", w.Code, w.Body.Len())
	}
}

// Nothing but the embedded files is reachable, by no path that climbs, hides or lists.
func TestNothingButTheShippedFilesIsServed(t *testing.T) {
	for _, p := range []string{
		"/ui/", "/ui", "/ui/nothing.js", "/ui/../go.mod", "/ui/%2e%2e/go.mod", "/ui/..%2fgui.go", "/ui/./app.js", "/ui//app.js", "/ui/app.js/", "/ui/app.js/x",
		"/index.html", "/ui/index.html", "/gui.go", "/ui/.hidden", "/ui/app.js%00.css", "/ui/APP.JS", "/ui/app.js?x=1#y", "/x", "/v1/status",
	} {
		w := get(t, http.MethodGet, p)
		if p == "/ui/app.js?x=1#y" { // a query is no part of the path: the file, as it is
			if w.Code != http.StatusOK {
				t.Errorf("%s: %d", p, w.Code)
			}
			continue
		}
		if w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions} {
		w := get(t, m, "/")
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s: %d %q", m, w.Code, w.Header().Get("Allow"))
		}
	}
}

func TestEveryAnswerCarriesTheHeadersOfAPageThatHoldsASession(t *testing.T) {
	for _, p := range []string{"/", "/ui/app.js", "/ui/app.css", "/ui/logo-icon.svg", "/ui/nothing", "/x"} {
		h := get(t, http.MethodGet, p).Header()
		csp := h.Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'none'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'", "object-src 'none'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("%s: the policy lacks %q: %s", p, want, csp)
			}
		}
		if strings.Contains(csp, "unsafe-inline") && !strings.HasSuffix(p, ".svg") || strings.Contains(csp, "unsafe-eval") || strings.Contains(csp, "*") || strings.Contains(csp, "http:") {
			t.Errorf("%s: a policy that lets script in: %s", p, csp)
		}
		for k, v := range map[string]string{"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store", "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin"} {
			if h.Get(k) != v {
				t.Errorf("%s: %s is %q", p, k, h.Get(k))
			}
		}
		if h.Get("Permissions-Policy") == "" || h.Get("Strict-Transport-Security") == "" {
			t.Errorf("%s: no Permissions-Policy or HSTS", p)
		}
	}
	csp := get(t, http.MethodGet, "/").Header().Get("Content-Security-Policy")
	for _, want := range []string{"script-src 'self'", "style-src 'self'", "connect-src 'self'", "img-src 'self'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("the page's policy lacks %q: %s", want, csp)
		}
	}
	for _, want := range []string{"require-trusted-types-for 'script'", "trusted-types 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("the page's policy lacks %q", want)
		}
	}
	if pp := get(t, http.MethodGet, "/").Header().Get("Permissions-Policy"); strings.Contains(pp, "interest-cohort") {
		t.Errorf("an obsolete directive: %s", pp)
	}
	if csp := get(t, http.MethodGet, "/ui/logo-icon.svg").Header().Get("Content-Security-Policy"); !strings.Contains(csp, "sandbox") {
		t.Errorf("an image opened as a page is not sandboxed: %s", csp)
	}
}

// What the shell is made of is checked as text, so that nothing that lets markup or code of the page's own making run can be added by a later change.
func TestTheShippedFilesHoldNothingThatWouldLetScriptIn(t *testing.T) {
	bad := map[string]*regexp.Regexp{
		"innerHTML":       regexp.MustCompile(`(?i)\.(inner|outer)HTML|insertAdjacentHTML|document\.write|createContextualFragment|DOMParser`),
		"eval":            regexp.MustCompile(`\beval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*["'` + "`" + `]|setInterval\s*\(\s*["'` + "`" + `]|importScripts|\.srcdoc`),
		"inline handler":  regexp.MustCompile(`(?i)\son[a-z]+\s*=`),
		"javascript url":  regexp.MustCompile(`(?i)javascript:|data:text/html|vbscript:`),
		"inline script":   regexp.MustCompile(`(?is)<script(?:\s[^>]*)?>\s*[^<\s]`),
		"inline style":    regexp.MustCompile(`(?is)<style|\sstyle\s*=`),
		"external":        regexp.MustCompile(`(?i)(src|href|action|@import|url\()\s*[=(]?\s*["']?(https?:)?//`),
		"remote storage":  regexp.MustCompile(`localStorage\.setItem\(\s*["']token`),
		"cookie":          regexp.MustCompile(`document\.cookie`),
		"console of data": regexp.MustCompile(`console\.(log|debug|info)\(`),
	}
	err := fs.WalkDir(assets, "assets", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(p, ".svg") {
			return err
		}
		b, err := fs.ReadFile(assets, p)
		if err != nil {
			return err
		}
		for name, re := range bad {
			if loc := re.FindIndex(b); loc != nil {
				t.Errorf("%s: %s: %q", p, name, b[loc[0]:min(loc[1]+20, len(b))])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	idx, _ := fs.ReadFile(assets, "assets/index.html")
	for _, want := range []string{`<script type="module" src="/ui/app.js">`, `<link rel="stylesheet" href="/ui/app.css">`, `<meta name="viewport"`, `lang="en"`, `<noscript>`} {
		if !strings.Contains(string(idx), want) {
			t.Errorf("index.html lacks %q", want)
		}
	}
	for _, name := range []string{"logo-horizontal.svg", "logo-horizontal-light.svg", "logo-icon.svg"} {
		svg, err := fs.ReadFile(assets, "assets/ui/"+name)
		if err != nil || regexp.MustCompile(`(?i)<script|on[a-z]+=|href=|<image|<foreignObject`).Match(svg) {
			t.Errorf("%s: %v (or it holds active content)", name, err)
		}
	}
}

func TestTheThemeHasTheBrandColoursAndBothSchemes(t *testing.T) {
	css, _ := fs.ReadFile(assets, "assets/ui/app.css")
	for _, want := range []string{"#1F3B57", "#2E7D8A", "#2E9DB0", "#22496B", "#555555", "prefers-color-scheme: dark", `data-theme="dark"`, `data-theme="light"`, "@media (max-width"} {
		if !strings.Contains(strings.ToUpper(string(css)), strings.ToUpper(want)) {
			t.Errorf("app.css lacks %s", want)
		}
	}
}

// The logic of the page that is not about the page is plain functions, and is tested with node when it is there (CI without node skips it).
func TestTheLogicOfThePageRunsItsOwnTests(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	out, err := exec.CommandContext(context.Background(), node, "--test", "lib_test.mjs").CombinedOutput() //nolint:gosec // the test file of this package
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// The example data in the editor is for a visual review: a release never starts a section from it. The switch is one line of one file, false; nothing else
// names it but the editor, which hands it only to the two functions that read it.
func TestShippedFormDoesNotPrefillExamples(t *testing.T) {
	b, err := assets.ReadFile("assets/ui/preview.js")
	if err != nil {
		t.Fatal(err)
	}
	lines := regexp.MustCompile(`(?m)^export const PREFILL_EXAMPLES = false;$`).FindAllString(string(b), -1)
	if len(lines) != 1 || strings.Count(string(b), "PREFILL_EXAMPLES") != 1 {
		t.Fatalf("preview.js must hold exactly one PREFILL_EXAMPLES, false:\n%s", b)
	}
	err = fs.WalkDir(assets, "assets", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".js") || strings.HasSuffix(p, "preview.js") {
			return err
		}
		src, err := assets.ReadFile(p)
		if err != nil {
			return err
		}
		if !strings.Contains(string(src), "PREFILL_EXAMPLES") {
			return nil
		}
		if !strings.HasSuffix(p, "config.js") {
			t.Errorf("%s names the review switch", p)
			return nil
		}
		for _, l := range strings.Split(string(src), "\n") {
			if strings.Contains(l, "PREFILL_EXAMPLES") && !strings.Contains(l, "from './preview.js'") && !strings.Contains(l, "startValue(") && !strings.Contains(l, "newItem(") {
				t.Errorf("%s uses the switch in a way the test does not know: %s", p, l)
			}
		}
		for _, l := range strings.Split(string(src), "\n") {
			if (strings.Contains(l, "startValue(") || strings.Contains(l, "newItem(")) && !strings.Contains(l, "PREFILL_EXAMPLES") && !strings.HasPrefix(strings.TrimSpace(l), "import") {
				t.Errorf("%s: a start value that is not governed by the switch: %s", p, l)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
