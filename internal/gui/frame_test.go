// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func getFrom(t *testing.T, origin func() string, path string) http.Header {
	t.Helper()
	w := httptest.NewRecorder()
	HandlerFraming(origin).ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil))
	return w.Header()
}

func directive(csp, name string) (string, bool) {
	for _, d := range strings.Split(csp, ";") {
		d = strings.TrimSpace(d)
		if d == name || strings.HasPrefix(d, name+" ") {
			return strings.TrimSpace(strings.TrimPrefix(d, name)), true
		}
	}
	return "", false
}

// Without a Grafana the page frames nothing: the plain handler, and the handler whose origin is empty, answer with the one policy.
func TestThePageFramesNothingWithoutAGrafana(t *testing.T) {
	for name, h := range map[string]http.Header{
		"plain":  get(t, http.MethodGet, "/").Header(),
		"empty":  getFrom(t, func() string { return "" }, "/"),
		"nil":    getFrom(t, nil, "/"),
		"others": getFrom(t, func() string { return "" }, "/ui/app.js"),
	} {
		csp := h.Get("Content-Security-Policy")
		if _, ok := directive(csp, "frame-src"); ok {
			t.Errorf("%s: %s", name, csp)
		}
		if v, _ := directive(csp, "default-src"); v != "'none'" {
			t.Errorf("%s: a frame would fall back to %q", name, v)
		}
	}
}

// With one, the page may frame that origin and nothing else, and its own framing stays refused.
func TestThePageMayFrameTheConfiguredOriginOnly(t *testing.T) {
	for _, origin := range []string{"https://grafana.example.com", "https://grafana.example.com:3000", "https://[2001:db8::5]:3000", "https://198.51.100.20", "http://localhost:3000", "http://127.0.0.1:3000", "http://[::1]:3000"} {
		csp := getFrom(t, func() string { return origin }, "/").Get("Content-Security-Policy")
		if v, ok := directive(csp, "frame-src"); !ok || v != origin {
			t.Errorf("%s: frame-src %q (%v): %s", origin, v, ok, csp)
		}
		if strings.Count(csp, "frame-src") != 1 || strings.Contains(csp, "*") {
			t.Errorf("%s: %s", origin, csp)
		}
		for name, want := range map[string]string{"default-src": "'none'", "frame-ancestors": "'none'", "script-src": "'self'", "connect-src": "'self'", "object-src": "'none'", "base-uri": "'none'", "form-action": "'none'", "style-src": "'self'", "img-src": "'self'"} {
			if v, _ := directive(csp, name); v != want {
				t.Errorf("%s: %s is %q", origin, name, v)
			}
		}
		if !strings.Contains(csp, "require-trusted-types-for 'script'") || !strings.Contains(csp, "trusted-types 'none'") {
			t.Errorf("%s: %s", origin, csp)
		}
		if h := getFrom(t, func() string { return origin }, "/"); h.Get("Cross-Origin-Opener-Policy") != "same-origin" || h.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%v", h)
		}
	}
}

// Only the page that makes the frame has the permission: the scripts, the styles and the pictures are not pages, and the answer for a path that is not there is not one.
func TestOnlyTheShellCarriesTheFramePermission(t *testing.T) {
	origin := func() string { return "https://grafana.example.com" }
	for _, p := range []string{"/ui/app.js", "/ui/app.css", "/ui/logo-icon.svg", "/ui/nothing", "/x"} {
		csp := getFrom(t, origin, p).Get("Content-Security-Policy")
		if _, ok := directive(csp, "frame-src"); ok {
			t.Errorf("%s: %s", p, csp)
		}
	}
}

// What the configuration holds is checked again here, because what goes into a header must never be a policy of someone's making: a bad value gives the page that frames nothing.
func TestAnOriginThatIsNotPlainIsNeverPutInThePolicy(t *testing.T) {
	for _, bad := range []string{
		"*", "https://*", "https://*.example.com", "https:", "https://", "https", "http://grafana.example.com", "http://10.0.0.5:3000", "ftp://grafana.example.com",
		"https://grafana.example.com; script-src *", "https://grafana.example.com;", "https://grafana.example.com script-src", "https://grafana.example.com,https://evil.example.com",
		"https://grafana.example.com/", "https://grafana.example.com/path", "https://grafana.example.com?x", "https://grafana.example.com#x", "https://user@grafana.example.com",
		"https://user:pw@grafana.example.com", "https://grafana.example.com\n", "https://grafana.example.com\r\nX-Evil: 1", "https://grafana.example.com\x00", " https://grafana.example.com",
		"'self'", "'none'", "data:", "blob:", "javascript:alert(1)", "https://gra_fana.example.com", "https://grafana.example.com:0", "https://grafana.example.com:70000", "https://grafana.example.com:",
		"HTTPS://grafana.example.com", "https://GRAFANA.example.com", "https://grafana.example.com'", "https://grafana.example.com\"", "https://grafana.example.com%2f", "https://0.0.0.0:3000", "https://" + strings.Repeat("a", 300) + ".example.com",
	} {
		h := getFrom(t, func() string { return bad }, "/")
		csp := h.Get("Content-Security-Policy")
		if _, ok := directive(csp, "frame-src"); ok || csp != pagePolicy {
			t.Errorf("%q gave %q", bad, csp)
		}
		if strings.ContainsAny(strings.Join(h.Values("Content-Security-Policy"), ""), "\r\n") || len(h.Values("Content-Security-Policy")) != 1 {
			t.Errorf("%q split the header", bad)
		}
		if h.Get("X-Evil") != "" {
			t.Errorf("%q made a header", bad)
		}
	}
}

// The origin is asked for at each request: a change of the configuration is the next page's policy, and there is nothing to restart.
func TestTheOriginFollowsTheConfigurationAtEachRequest(t *testing.T) {
	cur := ""
	h := HandlerFraming(func() string { return cur })
	csp := func() string {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil))
		return w.Header().Get("Content-Security-Policy")
	}
	if strings.Contains(csp(), "frame-src") {
		t.Fatal("a frame before there is a Grafana")
	}
	cur = "https://one.example.com"
	if !strings.Contains(csp(), "frame-src https://one.example.com;") && !strings.HasSuffix(csp(), "frame-src https://one.example.com") {
		t.Errorf("%s", csp())
	}
	cur = "https://two.example.com"
	if c := csp(); strings.Contains(c, "one.example.com") || !strings.Contains(c, "https://two.example.com") {
		t.Errorf("%s", c)
	}
	cur = ""
	if strings.Contains(csp(), "frame-src") {
		t.Error("the permission outlived the setting")
	}
}
