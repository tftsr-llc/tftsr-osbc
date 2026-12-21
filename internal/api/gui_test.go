// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/gui"
)

func withGUI(d *Deps) { d.GUI = gui.Handler() }

func TestTheWebInterfaceIsServedOnlyWhenTheServerIsGivenOne(t *testing.T) {
	h := newHarness(t)
	if r := h.req("GET", "/", "", "127.0.0.1:5555", nil); r.status != 404 || r.errCode(t) != "not_found" {
		t.Errorf("a server without an interface: %d %s", r.status, r.body)
	}
	h = newHarnessWith(t, withGUI)
	r := h.req("GET", "/", "", "127.0.0.1:5555", nil)
	if r.status != 200 || !strings.Contains(string(r.body), "<title>TFTSR SBC</title>") {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if r := h.req("GET", "/ui/app.js", "", "127.0.0.1:5555", nil); r.status != 200 {
		t.Errorf("app.js: %d", r.status)
	}
}

// The interface sits behind the access list like the API: it is not a way to learn that the service is there.
func TestTheWebInterfaceIsBehindTheAccessList(t *testing.T) {
	h := newHarnessWith(t, withGUI)
	for _, p := range []string{"/", "/ui/app.js", "/ui/nothing"} {
		if r := h.req("GET", p, "", "203.0.113.9:5555", nil); r.status != 403 || r.errCode(t) != "forbidden_source" {
			t.Errorf("%s from outside: %d %s", p, r.status, r.body)
		}
	}
}

// The API keeps its own answers and headers: only the shell's two paths are the interface's.
func TestTheWebInterfaceDoesNotTakeAnythingOfTheAPI(t *testing.T) {
	h := newHarnessWith(t, withGUI)
	if r := h.req("GET", "/v1/nowhere", "", "127.0.0.1:5555", nil); r.status != 404 || r.errCode(t) != "not_found" {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := h.req("GET", "/nowhere", "", "127.0.0.1:5555", nil); r.status != 404 || r.errCode(t) != "not_found" {
		t.Errorf("%d %s", r.status, r.body)
	}
	for _, m := range []string{"POST", "PUT", "DELETE"} {
		if r := h.req(m, "/", "", "127.0.0.1:5555", nil); r.status != 404 || r.errCode(t) != "not_found" {
			t.Errorf("%s /: %d %s", m, r.status, r.body)
		}
	}
	r := h.req("GET", "/v1/openapi.json", "", "127.0.0.1:5555", nil)
	if r.status != 200 || r.header.Get("Content-Security-Policy") != "default-src 'none'; frame-ancestors 'none'" || !strings.HasPrefix(r.header.Get("Content-Type"), "application/json") {
		t.Errorf("the API's own headers changed: %d %v", r.status, r.header)
	}
	if r := h.req("GET", "/", "", "127.0.0.1:5555", nil); !strings.Contains(r.header.Get("Content-Security-Policy"), "script-src 'self'") || r.header.Get("Content-Type") != "text/html; charset=utf-8" {
		t.Errorf("the page's headers: %v", r.header)
	}
}
