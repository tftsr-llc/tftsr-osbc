// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
)

func TestShowVersionNamesTheBuildsAndOffersTheSource(t *testing.T) {
	e := newEnv(t)
	e.user("ada", auth.RoleAuditor) // an auditor may not read the status, and is offered the source all the same
	s, out, _ := e.loggedIn("ada")
	run(t, s, "show version")
	want := "osbc-cli " + buildinfo.Version + ": " + buildinfo.SPDX + "; source code: " + buildinfo.SourceURL + "\n" +
		"server version: test; " + buildinfo.SPDX + "; source code: " + buildinfo.SourceURL + "\n"
	if out.String() != want {
		t.Errorf("got %q, want %q", out, want)
	}
}

func TestShowVersionNeedsNoSession(t *testing.T) {
	e := newEnv(t)
	s, out, _ := e.shell()
	run(t, s, "show version")
	if !strings.Contains(out.String(), "server version: test;") || !strings.Contains(out.String(), buildinfo.SourceURL) {
		t.Errorf("%q", out)
	}
}

func TestShowVersionInJSONHasTheClientAndTheServer(t *testing.T) {
	e := newEnv(t)
	s, out, _ := e.shell()
	s.JSON = true
	run(t, s, "show version")
	var got struct {
		Client struct {
			Version string `json:"version"`
			License string `json:"license"`
			URL     string `json:"url"`
		} `json:"client"`
		Server struct {
			Version string `json:"version"`
			Source  struct {
				License string `json:"license"`
				URL     string `json:"url"`
			} `json:"source"`
		} `json:"server"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("%v: %q", err, out)
	}
	if got.Client.URL != buildinfo.SourceURL || got.Client.License != buildinfo.SPDX || got.Client.Version != buildinfo.Version ||
		got.Server.Version != "test" || got.Server.Source.URL != buildinfo.SourceURL || got.Server.Source.License != buildinfo.SPDX {
		t.Errorf("%+v", got)
	}
}

func TestShowVersionWithoutAReachableServerStillOffersTheClientsSourceAndFails(t *testing.T) {
	e := newEnv(t)
	s, out, _ := e.shell()
	e.srv.Close()
	for _, json := range []bool{false, true} {
		out.Reset()
		s.JSON = json
		if err := s.Exec(t.Context(), "show version"); err == nil {
			t.Errorf("json=%v: an unreachable server is a failure", json)
		}
		if !strings.Contains(out.String(), buildinfo.SourceURL) {
			t.Errorf("json=%v: the client's own offer is printed whatever the server does: %q", json, out)
		}
	}
}

// aboutBody is the answer of /v1/source with the given texts, whatever they contain.
func aboutBody(version, license, url string) string {
	b, err := json.Marshal(map[string]any{"version": version, "source": map[string]string{"license": license, "url": url}})
	if err != nil {
		panic(err)
	}
	return string(b)
}

// hostile starts a server that answers every request with body, and a shell that trusts it.
func hostile(t *testing.T, body string) (*Shell, *bytes.Buffer) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(srv.URL, ca, "")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	return &Shell{Client: c, Out: &out, Err: &out, Server: srv.URL}, &out
}

func TestAHostileServerCannotSpoofTheSourceOffer(t *testing.T) {
	for name, url := range map[string]string{ //nolint:gosec // a test URL with a made-up user and password
		"escape sequence": "https://example.org/\u001b[2J",
		"bidi override":   "https://example.org/\u202egnp",
		"zero width":      "https://exa\u200bmple.org/x",
		"homoglyph":       "https://g\u0456thub.com/tftsr-llc/tftsr-osbc",
		"bom":             "https://\ufeffexample.org/x",
		"http":            "http://example.org/x",
		"credentials":     "https://user:pw@example.org/x",
		"empty":           "",
	} {
		t.Run(name, func(t *testing.T) {
			s, out := hostile(t, aboutBody("1", "AGPL-3.0-only", url))
			run(t, s, "show version")
			for _, bad := range []string{"\x1b", "\u202e", "\u200b", "\u0456", "\ufeff", "pw@"} {
				if strings.Contains(out.String(), bad) {
					t.Errorf("%q reached the terminal: %q", bad, out)
				}
			}
			if !strings.Contains(out.String(), "server version: 1;") || !strings.Contains(out.String(), "source code: (") {
				t.Errorf("the server's part says it has no valid offer: %q", out)
			}
		})
	}
	// text that is not an offer at all is cleaned like every other text from the server
	s, out := hostile(t, aboutBody("1\u001b[31m\u200b", "AGPL\u202e", "https://example.org/x"))
	run(t, s, "show version")
	for _, bad := range []string{"\x1b", "\u202e", "\u200b"} {
		if strings.Contains(out.String(), bad) {
			t.Errorf("%q reached the terminal: %q", bad, out)
		}
	}
}

func TestAnOlderServerWithoutAnOfferIsSaidSo(t *testing.T) {
	s, out := hostile(t, `{"version":"1"}`)
	run(t, s, "show version")
	if !strings.Contains(out.String(), "source code: (not reported)") {
		t.Errorf("%q", out)
	}
}

func TestInvisibleCharactersAreRemovedFromServerText(t *testing.T) {
	in := "a\u200bb\u200cc\u200dd\u200ee\u200ff\u061cg\ufeffh"
	if got := Safe(in); strings.ContainsAny(got, "\u200b\u200c\u200d\u200e\u200f\u061c\ufeff") {
		t.Errorf("Safe: %q", got)
	}
	if got := escapeControls(in); strings.ContainsAny(got, "\u200b\u200c\u200d\u200e\u200f\u061c\ufeff") || !strings.Contains(got, `\u200b`) {
		t.Errorf("escapeControls: %q", got)
	}
	if Safe("normal text, 日本語 and ünïcode stay") != "normal text, 日本語 and ünïcode stay" {
		t.Error("ordinary text was changed")
	}
}

func TestAHostileServerCannotSpoofTheSourceOfferInJSONEither(t *testing.T) {
	for name, url := range map[string]string{ //nolint:gosec // test URLs with a made-up user and password
		"http":        "http://example.org/x",
		"credentials": "https://user:pw@example.org/x",
		"loopback":    "https://127.1/x",
		"homoglyph":   "https://g\u0456thub.com/x",
		"escape":      "https://example.org/\u001b[2J",
		// the words the client itself prints for a missing or invalid offer must not pass for an offer
		"placeholder":  "(the server sent no valid source URL)",
		"placeholder2": "(not reported)",
	} {
		t.Run(name, func(t *testing.T) {
			s, out := hostile(t, aboutBody("1", "AGPL-3.0-only", url))
			s.JSON = true
			run(t, s, "show version")
			var got struct {
				Server struct {
					Source struct {
						URL *string `json:"url"`
					} `json:"source"`
				} `json:"server"`
			}
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatalf("%v: %q", err, out)
			}
			if got.Server.Source.URL != nil {
				t.Errorf("an offer that is not valid was passed on: %q", *got.Server.Source.URL)
			}
			for _, bad := range []string{"pw@", "127.1", "\x1b", "\u0456"} {
				if strings.Contains(out.String(), bad) {
					t.Errorf("%q reached the output: %q", bad, out)
				}
			}
		})
	}
	s, out := hostile(t, aboutBody("1", "AGPL-3.0-only", "https://git.example.org/acme/osbc"))
	s.JSON = true
	run(t, s, "show version")
	if !strings.Contains(out.String(), `"url": "https://git.example.org/acme/osbc"`) {
		t.Errorf("a valid offer is passed on: %q", out)
	}
}

func TestShowStatusSaysUnlimitedAndTheEndOfUpdates(t *testing.T) {
	s, out := hostile(t, `{"version":"1","time":"2026-11-30T12:00:00Z","source":{"license":"AGPL-3.0-only","url":"https://git.example.org/x"},`+
		`"license":{"state":"support_ended","edition":"psap","max_sessions":0,"unlimited":true,"updates_until":"2027-05-01T00:00:00Z","notice":"the system keeps working"}}`)
	run(t, s, "show status")
	got := out.String()
	for _, want := range []string{"unlimited sessions", "updates until 2027-05-01", "NOTICE: the system keeps working"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in %q", want, got)
		}
	}
	if strings.Contains(got, "0 sessions") {
		t.Errorf("an unlimited license is not shown as 0 sessions: %q", got)
	}
}
