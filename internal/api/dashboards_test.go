// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/dashboards"
)

// exporterMetrics reads the exporter's own source for the metrics it can write: name and type, as the families are declared (p.family, perServer and
// the like all give the name and then the type). A histogram also has the series _bucket, _sum and _count.
func exporterMetrics(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal("no source", err)
	}
	decl := regexp.MustCompile(`"(osbc_[a-z0-9_]+)",\s*"(gauge|counter|histogram)"`)
	out := map[string]string{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f) //nolint:gosec // a file of this package
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range decl.FindAllStringSubmatch(string(b), -1) {
			out[m[1]] = m[2]
		}
	}
	if len(out) < 40 {
		t.Fatalf("only %d metrics found in the source", len(out))
	}
	return out
}

// seriesType is the type of a series name as it is scraped: a family's own name, or a histogram's _bucket, _sum, _count.
func seriesType(known map[string]string, name string) (string, bool) {
	if typ, ok := known[name]; ok {
		return typ, true
	}
	for _, suf := range []string{"_bucket", "_sum", "_count"} {
		if base, ok := strings.CutSuffix(name, suf); ok && known[base] == "histogram" {
			return "counter", true
		}
	}
	return "", false
}

// queriesOf is every query of a dashboard: the expressions of its panels and the queries of its variables.
func queriesOf(t *testing.T, raw []byte) []string {
	t.Helper()
	var d struct {
		Templating struct {
			List []struct {
				Query any `json:"query"`
			} `json:"list"`
		} `json:"templating"`
		Panels []struct {
			Targets []struct {
				Expr string `json:"expr"`
			} `json:"targets"`
		} `json:"panels"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range d.Panels {
		for _, tg := range p.Targets {
			out = append(out, tg.Expr)
		}
	}
	for _, v := range d.Templating.List {
		switch q := v.Query.(type) {
		case string:
			out = append(out, q)
		case map[string]any:
			if s, ok := q["query"].(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

// A rename of a metric fails here instead of leaving a panel empty: every metric a prebuilt dashboard asks for is one the exporter declares, rate() and
// increase() are asked only of counters, and every kind of a signalling counter it names is one the manual lists.
func TestTheShippedDashboardsUseOnlyMetricsTheExporterHas(t *testing.T) {
	known := exporterMetrics(t)
	manual, err := os.ReadFile(filepath.Join("..", "..", "docs", "MONITORING.md"))
	if err != nil {
		t.Fatal(err)
	}
	name := regexp.MustCompile(`\bosbc_[a-z0-9_]+`)
	over := regexp.MustCompile(`\b(rate|irate|increase|delta|deriv)\(\s*(osbc_[a-z0-9_]+)`)
	kinds := regexp.MustCompile(`kind\s*=~?\s*"([^"]+)"`)
	list, err := dashboards.List()
	if err != nil || len(list) == 0 {
		t.Fatal(err)
	}
	used := map[string]bool{}
	for _, info := range list {
		raw, _ := dashboards.Get(info.UID)
		qs := queriesOf(t, raw)
		if len(qs) < 5 {
			t.Errorf("%s: %d queries", info.UID, len(qs))
		}
		for _, q := range qs {
			names := name.FindAllString(q, -1)
			if len(names) == 0 && !strings.Contains(q, "label_values") {
				t.Errorf("%s: a query with no metric: %q", info.UID, q)
			}
			for _, n := range names {
				used[n] = true
				if _, ok := seriesType(known, n); !ok {
					t.Errorf("%s: %q asks for %s, which the exporter does not declare", info.UID, q, n)
				}
			}
			for _, m := range over.FindAllStringSubmatch(q, -1) {
				if typ, _ := seriesType(known, m[2]); typ != "counter" {
					t.Errorf("%s: %s() of %s, which is a %s", info.UID, m[1], m[2], typ)
				}
			}
			for _, m := range kinds.FindAllStringSubmatch(q, -1) {
				for _, k := range strings.Split(m[1], "|") {
					if !strings.Contains(string(manual), "`"+k+"`") {
						t.Errorf("%s: the counter kind %q is not in docs/MONITORING.md", info.UID, k)
					}
				}
			}
		}
	}
	// the metrics the owner asked for are charted somewhere: calls, sessions against the license, signalling, the relay, alarms and the pair
	for _, want := range []string{"osbc_up", "osbc_calls_up", "osbc_license_sessions_max", "osbc_signalling_up", "osbc_media_relay_up", "osbc_signalling_events_total", "osbc_alarms_active", "osbc_ha_active", "osbc_ha_peer_path_up"} {
		if !used[want] {
			t.Errorf("no dashboard charts %s", want)
		}
	}
}

func TestTheDashboardRoutesNeedTheStatusPermission(t *testing.T) {
	h := newHarness(t)
	for _, p := range []string{"/v1/dashboards", "/v1/dashboards/osbc-overview", "/v1/dashboards/osbc-overview.json"} {
		if r := h.do("GET", p, "", nil); r.status != 401 || r.header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s anonymous: %d", p, r.status)
		}
		if r := h.do("GET", p, h.login("ada"), nil); r.status != 403 { // an auditor does not see the status
			t.Errorf("%s as auditor: %d", p, r.status)
		}
		for _, who := range []string{"vera", "oscar", "alice"} {
			if r := h.do("GET", p, h.login(who), nil); r.status != 200 {
				t.Errorf("%s as %s: %d %s", p, who, r.status, r.body)
			}
		}
	}
	// read only: nothing else is a method of these routes
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if r := h.do(m, "/v1/dashboards/osbc-overview", h.login("alice"), nil); r.status != 405 && r.status != 404 {
			t.Errorf("%s: %d", m, r.status)
		}
	}
}

func TestTheDashboardListNamesTheShippedDashboardsAndTheConfiguredGrafana(t *testing.T) {
	h := newHarness(t)
	r := h.do("GET", "/v1/dashboards", h.login("vera"), nil)
	var got DashboardsResponse
	if err := json.Unmarshal(r.body, &got); err != nil || r.status != 200 {
		t.Fatalf("%d %s %v", r.status, r.body, err)
	}
	want, _ := dashboards.List()
	if len(got.Dashboards) != len(want) || got.GrafanaURL != "" {
		t.Fatalf("%+v", got)
	}
	for i, d := range got.Dashboards {
		if d.UID != want[i].UID || d.Title != want[i].Title || d.Description == "" || len(d.Tags) == 0 {
			t.Errorf("%d: %+v", i, d)
		}
	}
	if strings.Contains(string(r.body), "panels") {
		t.Error("the list carries the dashboards themselves")
	}
	// the configured address, as the configuration holds it in canonical form
	h = newHarnessWith(t, func(d *Deps) { d.GrafanaURL = func() string { return "https://Grafana.example.com:3000/g/" } })
	r = h.do("GET", "/v1/dashboards", h.login("vera"), nil)
	if j := r.json(t); j["grafana_url"] != "https://grafana.example.com:3000/g" {
		t.Errorf("%s", r.body)
	}
	// an address that fails the check is not given on, whatever put it there
	for _, bad := range []string{"http://grafana.example.com", "https://x.example.com/?a=b", "javascript:alert(1)", "https://a.example.com; script-src *"} {
		h = newHarnessWith(t, func(d *Deps) { d.GrafanaURL = func() string { return bad } })
		if j := h.do("GET", "/v1/dashboards", h.login("vera"), nil).json(t); j["grafana_url"] != nil {
			t.Errorf("%q was given on: %v", bad, j["grafana_url"])
		}
	}
}

func TestADashboardIsDownloadedAsTheFileThatShipped(t *testing.T) {
	h := newHarness(t)
	want, _ := dashboards.Get("osbc-calls")
	for _, p := range []string{"/v1/dashboards/osbc-calls", "/v1/dashboards/osbc-calls.json"} {
		r := h.do("GET", p, h.login("vera"), nil)
		if r.status != 200 || !bytes.Equal(r.body, want) {
			t.Fatalf("%s: %d", p, r.status)
		}
		if ct := r.header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("content type %q", ct)
		}
		if cd := r.header.Get("Content-Disposition"); cd != `attachment; filename="osbc-calls.json"` {
			t.Errorf("disposition %q", cd)
		}
		if r.header.Get("Cache-Control") != "no-store" || r.header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%v", r.header)
		}
	}
	for _, p := range []string{"/v1/dashboards/nothing", "/v1/dashboards/nothing.json", "/v1/dashboards/OSBC-CALLS", "/v1/dashboards/osbc-calls.json.json", "/v1/dashboards/..%2fserver", "/v1/dashboards/osbc-calls%00", "/v1/dashboards/%2e%2e"} {
		r := h.do("GET", p, h.login("vera"), nil)
		if r.status != 404 || r.errCode(t) != "not_found" {
			t.Errorf("%s: %d %s", p, r.status, r.body)
		}
	}
}

func TestTheDashboardRoutesAreInTheOpenAPIDocument(t *testing.T) {
	h := newHarness(t)
	doc := string(h.do("GET", "/v1/openapi.json", "", nil).body)
	for _, want := range []string{`"/v1/dashboards"`, `"/v1/dashboards/{uid}"`, `"dashboards.list"`, `"dashboards.get"`} {
		if !strings.Contains(doc, want) {
			t.Errorf("%s is not in the document", want)
		}
	}
	var d struct {
		Paths map[string]map[string]struct {
			Responses map[string]struct {
				Content map[string]any `json:"content"`
			} `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal([]byte(doc), &d); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Paths["/v1/dashboards/{uid}"]["get"].Responses["200"].Content["application/json"]; !ok {
		t.Errorf("the download is not described as JSON: %v", d.Paths["/v1/dashboards/{uid}"]["get"].Responses["200"].Content)
	}
	if _, ok := d.Paths["/v1/metrics"]["get"].Responses["200"].Content["text/plain"]; !ok {
		t.Error("the metrics are no longer described as text")
	}
}
