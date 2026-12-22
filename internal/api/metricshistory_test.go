// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/dashboards"
	"github.com/tftsr-llc/tftsr-osbc/internal/metricshist"
)

func TestTheHistoryRouteNeedsTheStatusPermission(t *testing.T) {
	h := newHarness(t)
	p := "/v1/metrics/history?dashboard=osbc-overview&range=1h"
	if r := h.do("GET", p, "", nil); r.status != 401 || r.header.Get("WWW-Authenticate") == "" {
		t.Errorf("anonymous: %d", r.status)
	}
	if r := h.do("GET", p, h.login("ada"), nil); r.status != 403 {
		t.Errorf("auditor: %d", r.status)
	}
	for _, who := range []string{"vera", "oscar", "alice"} {
		if r := h.do("GET", p, h.login(who), nil); r.status != 200 {
			t.Errorf("%s: %d %s", who, r.status, r.body)
		}
	}
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if r := h.do(m, p, h.login("alice"), nil); r.status != 405 && r.status != 404 {
			t.Errorf("%s: %d", m, r.status)
		}
	}
}

func TestTheHistoryRefusesWhatIsNotAskedFor(t *testing.T) {
	h := newHarness(t)
	for _, q := range []string{"", "dashboard=osbc-overview", "range=1h", "dashboard=nothing&range=1h", "dashboard=osbc-overview&range=7d", "dashboard=osbc-overview&range=1H",
		"dashboard=osbc-overview&range=1h&extra=1", "dashboard=..%2fx&range=1h", "dashboard=osbc-overview&dashboard=osbc-calls&range=1h", "dashboard=osbc-overview&range=1h&range=24h"} {
		r := h.do("GET", "/v1/metrics/history?"+q, h.login("vera"), nil)
		if r.status != 400 || r.errCode(t) != "invalid" {
			t.Errorf("%q: %d %s", q, r.status, r.body)
		}
	}
}

func TestTheHistoryHasAnEmptyPanelForEveryDashboardBeforeTheFirstSample(t *testing.T) {
	h := newHarness(t)
	list, _ := dashboards.List()
	for _, d := range list {
		for _, rng := range []string{"1h", "24h"} {
			r := h.do("GET", "/v1/metrics/history?dashboard="+d.UID+"&range="+rng, h.login("vera"), nil)
			var got metricshist.Result
			if err := json.Unmarshal(r.body, &got); err != nil || r.status != 200 {
				t.Fatalf("%d %s %v", r.status, r.body, err)
			}
			if got.Dashboard != d.UID || got.Title != d.Title || got.Range != rng || len(got.Panels) < 5 {
				t.Errorf("%s %s: %+v", d.UID, rng, got)
			}
			if strings.Contains(string(r.body), "null,") && strings.Contains(string(r.body), `"series":null`) {
				t.Errorf("a list is null: %s", r.body)
			}
		}
	}
	if r := h.do("GET", "/v1/metrics/history?dashboard=osbc-overview&range=1h", h.login("vera"), nil); r.header.Get("Cache-Control") != "no-store" {
		t.Errorf("%v", r.header)
	}
}

func TestTheSamplerReadsTheSameMetricsAsTheExporter(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 3; i++ {
		h.clk.advance(metricshist.Step)
		h.srv.sampleHistory()
	}
	r := h.do("GET", "/v1/metrics/history?dashboard=osbc-overview&range=1h", h.login("vera"), nil)
	var got metricshist.Result
	if err := json.Unmarshal(r.body, &got); err != nil {
		t.Fatal(err)
	}
	var api *metricshist.PanelOut
	for i := range got.Panels {
		if got.Panels[i].ID == "api" {
			api = &got.Panels[i]
		}
	}
	if api == nil || len(api.Series) != 1 || len(api.Series[0].T) != 3 || api.Series[0].V[2] == nil || *api.Series[0].V[2] != 1 {
		t.Fatalf("%s", r.body)
	}
	if got.Now != h.clk.now().Unix() {
		t.Errorf("now %d", got.Now)
	}
	// the history holds no secret: the version is the only text, and no label of a sample (the alarm ids, the keys) is in it
	if strings.Contains(string(r.body), "alarm_active") {
		t.Errorf("%s", r.body)
	}
}

func TestTheHistoryRouteIsInTheOpenAPIDocument(t *testing.T) {
	h := newHarness(t)
	doc := string(h.do("GET", "/v1/openapi.json", "", nil).body)
	for _, want := range []string{`"/v1/metrics/history"`, `"metrics.history"`} {
		if !strings.Contains(doc, want) {
			t.Errorf("%s is not in the document", want)
		}
	}
}

func historyOf(t *testing.T, h *harness, rng string) metricshist.Result {
	t.Helper()
	r := h.do("GET", "/v1/metrics/history?dashboard=osbc-calls&range="+rng, h.login("vera"), nil)
	var got metricshist.Result
	if err := json.Unmarshal(r.body, &got); err != nil || r.status != 200 {
		t.Fatalf("%d %s %v", r.status, r.body, err)
	}
	return got
}

func TestThereIsNoDemoHistoryUnlessTheConfigurationAsksForIt(t *testing.T) {
	h := newHarness(t) // no DemoHistory in the dependencies
	for i := 0; i < 3; i++ {
		h.clk.advance(metricshist.Step)
		h.srv.sampleHistory()
	}
	got := historyOf(t, h, "24h")
	if got.DemoUntil != 0 || strings.Contains(string(h.do("GET", "/v1/metrics/history?dashboard=osbc-calls&range=24h", h.login("vera"), nil).body), "demo_until") {
		t.Errorf("demo_until %d without the setting", got.DemoUntil)
	}
	if n := len(got.Panels[0].Series); n > 0 && len(got.Panels[0].Series[0].T) > 3 {
		t.Errorf("more than the real samples: %d points", len(got.Panels[0].Series[0].T))
	}
}

func TestTheDemoHistoryComesAndGoesWithTheSettingAtTheNextSample(t *testing.T) {
	on := false
	h := newHarnessWith(t, func(d *Deps) { d.DemoHistory = func() bool { return on } })
	h.clk.advance(metricshist.Step)
	h.srv.sampleHistory()
	if got := historyOf(t, h, "24h"); got.DemoUntil != 0 {
		t.Fatalf("demo before it was asked for: %d", got.DemoUntil)
	}
	on = true
	h.clk.advance(metricshist.Step)
	h.srv.sampleHistory()
	got := historyOf(t, h, "24h")
	if got.DemoUntil == 0 || got.DemoUntil >= got.Now {
		t.Fatalf("demo_until %d now %d", got.DemoUntil, got.Now)
	}
	for _, p := range got.Panels {
		if p.ID == "calls_limit" && (len(p.Series) != 2 || len(p.Series[0].T) < metricshist.CoarsePoints-1) {
			t.Errorf("the demo did not fill the chart: %+v", p)
		}
	}
	// still on: the next sample does not seed again
	until := got.DemoUntil
	h.clk.advance(metricshist.Step)
	h.srv.sampleHistory()
	if g := historyOf(t, h, "24h"); g.DemoUntil != until {
		t.Errorf("demo_until moved from %d to %d", until, g.DemoUntil)
	}
	on = false
	h.clk.advance(metricshist.Step)
	h.srv.sampleHistory()
	got = historyOf(t, h, "24h")
	if got.DemoUntil != 0 {
		t.Errorf("demo_until %d after it was turned off", got.DemoUntil)
	}
	for _, p := range got.Panels {
		for _, s := range p.Series {
			if len(s.T) > 4 {
				t.Errorf("%s/%s: %d points are left, only the real samples should be", p.ID, s.Name, len(s.T))
			}
		}
	}
}

func TestTheDemoHistoryNeverReachesTheExports(t *testing.T) {
	h := newHarnessWith(t, func(d *Deps) { d.DemoHistory = func() bool { return true } })
	h.clk.advance(metricshist.Step)
	h.srv.sampleHistory()
	for _, p := range []string{"/v1/metrics", "/v1/alarms", "/v1/overview"} {
		body := string(h.do("GET", p, h.login("vera"), nil).body)
		for _, bad := range []string{"demo-trunk", "demo-email", "demo-webhook", "demo_until", `"example"`} {
			if strings.Contains(body, bad) {
				t.Errorf("%s has %q", p, bad)
			}
		}
	}
}
