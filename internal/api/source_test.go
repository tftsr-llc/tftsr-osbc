// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
)

func TestTheStatusOffersTheSourceOfTheBuild(t *testing.T) {
	h := newHarness(t)
	r := h.do("GET", "/v1/status", h.login("vera"), nil)
	src, _ := r.json(t)["source"].(map[string]any)
	if r.status != 200 || src["url"] != buildinfo.SourceURL || src["license"] != buildinfo.SPDX {
		t.Fatalf("%d %s", r.status, r.body)
	}
}

// AGPL section 13: every user who interacts with the program remotely is offered the source, so the offer needs no login and no permission.
func TestEveryoneIsOfferedTheSourceWithoutLoggingIn(t *testing.T) {
	h := newHarness(t)
	for name, tok := range map[string]string{"nobody": "", "auditor": h.login("ada"), "viewer": h.login("vera"), "a bad token": "not-a-token"} {
		r := h.do("GET", "/v1/source", tok, nil)
		m := r.json(t)
		src, _ := m["source"].(map[string]any)
		if r.status != 200 || m["version"] != "test" || src["url"] != buildinfo.SourceURL || src["license"] != buildinfo.SPDX {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
}

func TestTheOpenAPIDocumentCarriesTheOfferToo(t *testing.T) {
	h := newHarness(t)
	ext, _ := h.do("GET", "/v1/openapi.json", "", nil).json(t)["externalDocs"].(map[string]any)
	if ext["url"] != buildinfo.SourceURL || !strings.Contains(ext["description"].(string), "AGPL") {
		t.Errorf("%v", ext)
	}
}

func TestAServerWhoseBuildHasNoValidSourceOfferDoesNotStart(t *testing.T) {
	h := newHarness(t)
	deps := Deps{Auth: h.store, Audit: h.log, AuditDir: h.dir, AuditKey: h.key, Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	if _, err := New(deps); err != nil {
		t.Fatalf("the same dependencies with the default offer must give a server: %v", err)
	}
	deps.SourceURL = "http://example.org/not-https"
	_, err := New(deps)
	if err == nil || !strings.Contains(err.Error(), "source") || !strings.Contains(err.Error(), "https") {
		t.Fatalf("a server was built with a source offer that is not valid (AGPL section 13 needs the offer to reach the users), and the reason is not said: %v", err)
	}
}

func TestADifferentOfferIsServedWhenTheDepsSayIt(t *testing.T) {
	h := newHarness(t)
	deps := Deps{Auth: h.store, Audit: h.log, AuditDir: h.dir, AuditKey: h.key, Version: "x", Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, SourceURL: "https://git.example.org/acme/osbc"}
	srv, err := New(deps)
	if err != nil {
		t.Fatal(err)
	}
	if got := srv.sourceURL(); got != "https://git.example.org/acme/osbc" {
		t.Errorf("%q", got)
	}
}
