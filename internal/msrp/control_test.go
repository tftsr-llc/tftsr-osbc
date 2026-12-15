// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func ctl(t *testing.T) (*rig, *httptest.Server) {
	t.Helper()
	g := newRig(t, testConfig())
	srv := httptest.NewServer(Control(g.relay))
	t.Cleanup(srv.Close)
	return g, srv
}

func do(t *testing.T, method, url, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp.StatusCode, sb.String()
}

func openBody(g *rig) string {
	l := g.local()
	return `{"a":{"local_host":"` + l.Host + `","local_port":` + itoa(l.Port) + `,"accept":true,"peer":"msrp://127.0.0.1:40001/c1;tcp","allow":["127.0.0.0/8"]},` +
		`"b":{"local_host":"` + l.Host + `","local_port":` + itoa(l.Port) + `,"accept":true,"allow":["127.0.0.0/8"]}}`
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestASessionIsOpenedThroughTheControlInterface(t *testing.T) {
	g, srv := ctl(t)
	code, body := do(t, "POST", srv.URL+"/v1/sessions", openBody(g))
	if code != 201 {
		t.Fatalf("%d %s", code, body)
	}
	var out struct {
		ID string `json:"id"`
		A  struct{ Path string }
		B  struct{ Path string }
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if out.ID == "" || !strings.HasPrefix(out.A.Path, "msrp://127.0.0.9:") || !strings.HasSuffix(out.B.Path, ";tcp") || out.A.Path == out.B.Path {
		t.Fatalf("%+v", out)
	}
	if st := g.relay.Stats(); st.Sessions != 1 {
		t.Fatalf("%+v", st)
	}
	// the trunk's path arrives with the answer
	code, body = do(t, "POST", srv.URL+"/v1/sessions/"+out.ID+"/legs/1/peer", `{"peer":"msrp://127.0.0.1:40002/t1;tcp"}`)
	if code != 204 {
		t.Fatalf("%d %s", code, body)
	}
	if code, _ = do(t, "POST", srv.URL+"/v1/sessions/"+out.ID+"/legs/1/peer", `{"peer":"msrp://127.0.0.1:40003/t1;tcp"}`); code != 409 {
		t.Fatalf("a second peer: %d", code)
	}
	if code, _ = do(t, "DELETE", srv.URL+"/v1/sessions/"+out.ID, ""); code != 204 {
		t.Fatalf("%d", code)
	}
	if st := g.relay.Stats(); st.Sessions != 0 {
		t.Fatalf("%+v", st)
	}
	if code, _ = do(t, "DELETE", srv.URL+"/v1/sessions/"+out.ID, ""); code != 204 {
		t.Fatalf("a session that is gone is deleted again: %d", code)
	}
}

func TestTheControlInterfaceRefusesWhatItShould(t *testing.T) {
	g, srv := ctl(t)
	good := openBody(g)
	cases := []struct {
		name, method, path, body string
		want                     int
	}{
		{"unknown field", "POST", "/v1/sessions", strings.Replace(good, `"accept":true,"peer"`, `"accept":true,"extra":1,"peer"`, 1), 400},
		{"not json", "POST", "/v1/sessions", `{`, 400},
		{"trailing data", "POST", "/v1/sessions", good + `{}`, 400},
		{"bad cidr", "POST", "/v1/sessions", strings.Replace(good, "127.0.0.0/8", "nonsense", 1), 400},
		{"no allow list", "POST", "/v1/sessions", strings.Replace(good, `"allow":["127.0.0.0/8"]`, `"allow":[]`, 1), 400},
		{"bad peer", "POST", "/v1/sessions", strings.Replace(good, "msrp://127.0.0.1:40001/c1;tcp", "http://x", 1), 400},
		{"a name to connect to", "POST", "/v1/sessions", strings.Replace(strings.Replace(good, `"accept":true,"peer":"msrp://127.0.0.1:40001/c1;tcp"`, `"accept":false,"peer":"msrp://example.com:5000/c1;tcp"`, 1), "x", "x", 1), 422},
		{"wrong method", "GET", "/v1/sessions", "", 405},
		{"unknown session", "POST", "/v1/sessions/nosuch/legs/1/peer", `{"peer":"msrp://127.0.0.1:5000/t;tcp"}`, 404},
		{"unknown path", "GET", "/v2/x", "", 404},
		{"leg out of range", "POST", "/v1/sessions/x/legs/7/peer", `{}`, 404},
	}
	for _, c := range cases {
		if code, body := do(t, c.method, srv.URL+c.path, c.body); code != c.want {
			t.Errorf("%s: %d %s, want %d", c.name, code, body, c.want)
		}
	}
	if st := g.relay.Stats(); st.Sessions != 0 {
		t.Fatalf("a refused request opened a session: %+v", st)
	}
}

func TestTheControlInterfaceRefusesABigBody(t *testing.T) {
	_, srv := ctl(t)
	big := `{"a":"` + strings.Repeat("x", 100000) + `"}`
	if code, _ := do(t, "POST", srv.URL+"/v1/sessions", big); code != 413 && code != 400 {
		t.Fatalf("%d", code)
	}
}

func TestTheControlInterfaceTellsWhenTheRelayIsFull(t *testing.T) {
	g := newRig(t, func() Config { c := testConfig(); c.MaxSessions = 1; return c }())
	srv := httptest.NewServer(Control(g.relay))
	defer srv.Close()
	if code, body := do(t, "POST", srv.URL+"/v1/sessions", openBody(g)); code != 201 {
		t.Fatalf("%d %s", code, body)
	}
	if code, _ := do(t, "POST", srv.URL+"/v1/sessions", openBody(g)); code != 503 {
		t.Fatalf("%d", code)
	}
}

func TestTheStatsAreShown(t *testing.T) {
	g, srv := ctl(t)
	_, _ = do(t, "POST", srv.URL+"/v1/sessions", openBody(g))
	code, body := do(t, "GET", srv.URL+"/v1/stats", "")
	if code != 200 || !strings.Contains(body, `"sessions":1`) || !strings.Contains(body, `"opened":1`) {
		t.Fatalf("%d %s", code, body)
	}
}

func TestAPostWithoutJSONIsRefused(t *testing.T) {
	g, srv := ctl(t)
	req, err := http.NewRequestWithContext(t.Context(), "POST", srv.URL+"/v1/sessions", strings.NewReader(openBody(g)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "text/plain")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 415 {
		t.Fatalf("%d", resp.StatusCode)
	}
}
