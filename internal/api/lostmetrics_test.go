// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

func lostHarness(t *testing.T, mod func(*sigstatus.Status)) *harness {
	t.Helper()
	h, _, st := metricsHarness(t)
	st.Counters["lost_overflow_cac"] = 2
	st.Counters["lost_default_noanswer"] = 1
	st.Lost = &sigstatus.LostInfo{Configured: true, Up: true, MetricsOK: true, Servers: 2, Unavailable: 1,
		Outcomes: map[string]int64{"routed": 10, "timeout": 3, "unmapped-uri": 1},
		Latency:  &sigstatus.LostLatency{Sum: 1.5, Count: 14, Buckets: []sigstatus.LostBucket{{Le: 0.005, Count: 2}, {Le: 0.1, Count: 9}, {Le: 2, Count: 14}}}}
	if mod != nil {
		mod(st)
	}
	return h
}

func TestTheLostMetricsAreExposed(t *testing.T) {
	h := lostHarness(t, nil)
	m := parseProm(t, string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body))
	want := map[string]string{
		"osbc_lost_up": "1", "osbc_lost_servers": "2", "osbc_lost_servers_unavailable": "1",
		`osbc_lost_requests_total{outcome="routed"}`: "10", `osbc_lost_requests_total{outcome="timeout"}`: "3", `osbc_lost_requests_total{outcome="unmapped-uri"}`: "1",
		`osbc_lost_request_duration_seconds_bucket{le="0.005"}`: "2", `osbc_lost_request_duration_seconds_bucket{le="0.1"}`: "9",
		`osbc_lost_request_duration_seconds_bucket{le="2"}`: "14", `osbc_lost_request_duration_seconds_bucket{le="+Inf"}`: "14",
		"osbc_lost_request_duration_seconds_sum": "1.5", "osbc_lost_request_duration_seconds_count": "14",
		`osbc_signalling_events_total{kind="lost_overflow_cac"}`: "2", `osbc_signalling_events_total{kind="lost_default_noanswer"}`: "1",
	}
	for k, v := range want {
		if got, ok := m[k]; !ok || got != v {
			t.Errorf("%s: %q (%v), want %s", k, got, ok, v)
		}
	}
	text := string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body)
	if !strings.Contains(text, "# TYPE osbc_lost_request_duration_seconds histogram\n") || !strings.Contains(text, "# TYPE osbc_lost_requests_total counter\n") {
		t.Errorf("%s", text)
	}
}

// Only the labels that are bounded appear: the outcome (a closed list), the bound of a bucket and the kind of a counter. A location, a URI or a
// service URN in the status never reaches a label.
func TestTheLostMetricsCarryNoLabelButOutcomeAndLeAndNothingOfACall(t *testing.T) {
	h := lostHarness(t, func(st *sigstatus.Status) {
		st.Lost.Outcomes["urn:service:sos.police"] = 5 // a status that was not made by this build's helper
		st.Lost.Outcomes["sip:psap@example.org"] = 1
		st.Lost.Outcomes["geo:37.4,-122.0"] = 1
	})
	text := string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body)
	allowed := map[string]bool{}
	for _, o := range sigstatus.LostOutcomes {
		allowed[o] = true
	}
	seen := 0
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "osbc_lost_") {
			continue
		}
		seen++
		name, rest, _ := strings.Cut(line, " ")
		base, labels, _ := strings.Cut(name, "{")
		for _, l := range regexp.MustCompile(`(\w+)="([^"]*)"`).FindAllStringSubmatch(labels, -1) {
			switch {
			case base == "osbc_lost_requests_total" && l[1] == "outcome" && allowed[l[2]]:
			case strings.HasPrefix(base, "osbc_lost_request_duration_seconds_bucket") && l[1] == "le":
			default:
				t.Errorf("a label that does not belong: %s", line)
			}
		}
		_ = rest
	}
	if seen < 10 {
		t.Errorf("%d lost lines", seen)
	}
	for _, bad := range []string{"urn:", "sip:", "geo:", "example.org", "37.4"} {
		if strings.Contains(text, bad) {
			t.Errorf("the metrics hold %q", bad)
		}
	}
	m := parseProm(t, text)
	if m[`osbc_lost_requests_total{outcome="other"}`] != "7" {
		t.Errorf("other: %q", m[`osbc_lost_requests_total{outcome="other"}`])
	}
	// the labels of the whole exposition are only those the service has always had, plus outcome and le
	for _, l := range regexp.MustCompile(`[{,](\w+)="`).FindAllStringSubmatch(text, -1) {
		switch l[1] {
		case "version", "severity", "id", "key", "channel", "state", "kind", "trunk", "outcome", "le":
		default:
			t.Errorf("a new label name: %s", l[1])
		}
	}
}

func TestThereAreNoLostMetricsWithoutLoST(t *testing.T) {
	for name, mod := range map[string]func(*sigstatus.Status){
		"no block":       func(st *sigstatus.Status) { st.Lost = nil },
		"not configured": func(st *sigstatus.Status) { st.Lost = &sigstatus.LostInfo{} },
	} {
		h := lostHarness(t, mod)
		if text := string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body); strings.Contains(text, "osbc_lost_") {
			t.Errorf("%s: %s", name, text)
		}
	}
}

func TestACounterThatWasNotReadIsLeftOutNotShownAsZero(t *testing.T) {
	h := lostHarness(t, func(st *sigstatus.Status) {
		st.Lost.Up, st.Lost.MetricsOK, st.Lost.Servers, st.Lost.Unavailable, st.Lost.Outcomes, st.Lost.Latency = false, false, 0, 0, nil, nil
	})
	m := parseProm(t, string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body))
	if m["osbc_lost_up"] != "0" {
		t.Errorf("%q", m["osbc_lost_up"])
	}
	for k := range m {
		if strings.HasPrefix(k, "osbc_lost_") && k != "osbc_lost_up" {
			t.Errorf("%s is shown though it was not read", k)
		}
	}
}

// The channels for InfluxDB and OTLP take the same metrics: the histogram too.
func TestTheLostMetricsReachTheInfluxAndOTLPChannels(t *testing.T) {
	h := lostHarness(t, nil)
	flux := string(h.srv.InfluxMetrics("sbc1"))
	for _, want := range []string{
		"osbc_lost_up,host=sbc1 value=1i ",
		"osbc_lost_requests_total,host=sbc1,outcome=timeout value=3i ",
		"osbc_lost_request_duration_seconds_bucket,host=sbc1,le=0.1 value=9i ",
		"osbc_lost_request_duration_seconds_bucket,host=sbc1,le=+Inf value=14i ",
		"osbc_lost_request_duration_seconds_sum,host=sbc1 value=1.5 ",
		"osbc_lost_request_duration_seconds_count,host=sbc1 value=14i ",
	} {
		if !strings.Contains(flux, want) {
			t.Errorf("no point %q in:\n%s", want, flux)
		}
	}
	var doc struct {
		ResourceMetrics []struct {
			ScopeMetrics []struct {
				Metrics []struct {
					Name string
					Sum  *struct {
						IsMonotonic bool
						DataPoints  []struct {
							AsInt    string
							AsDouble *float64
						}
					}
					Gauge *struct{}
				}
			}
		}
	}
	if err := json.Unmarshal(h.srv.OTLPMetrics("sbc1"), &doc); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, m := range doc.ResourceMetrics[0].ScopeMetrics[0].Metrics {
		got[m.Name] = true
		if m.Name == "osbc_lost_request_duration_seconds_sum" {
			if m.Sum == nil || !m.Sum.IsMonotonic || len(m.Sum.DataPoints) != 1 || m.Sum.DataPoints[0].AsDouble == nil || *m.Sum.DataPoints[0].AsDouble != 1.5 {
				t.Errorf("%+v", m)
			}
		}
	}
	for _, n := range []string{"osbc_lost_up", "osbc_lost_servers", "osbc_lost_servers_unavailable", "osbc_lost_requests_total", "osbc_lost_request_duration_seconds_bucket", "osbc_lost_request_duration_seconds_sum", "osbc_lost_request_duration_seconds_count"} {
		if !got[n] {
			t.Errorf("OTLP has no %s: %v", n, got)
		}
	}
}

// The manuals list the metrics, the counters of the signalling service that LoST adds, the alarms and the rules.
func TestTheManualsDescribeTheLostMetricsCountersAndAlarms(t *testing.T) {
	read := func(n string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", "docs", n)) //nolint:gosec // a fixed folder of this repository, in a test
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	mon, al := read("MONITORING.md"), read("ALARMS.md")
	h := lostHarness(t, nil)
	text := string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body)
	n := 0
	for _, line := range strings.Split(text, "\n") {
		if name, ok := strings.CutPrefix(line, "# TYPE osbc_lost_"); ok {
			n++
			name, typ, _ := strings.Cut("osbc_lost_"+name, " ")
			if !strings.Contains(mon, "| `"+name+"` | "+typ+" |") {
				t.Errorf("MONITORING.md has no row for %s (%s)", name, typ)
			}
		}
	}
	if n != 5 {
		t.Errorf("%d lost families", n)
	}
	for _, k := range []string{"lost_overflow_cac", "lost_overflow_setup", "lost_overflow_unavailable", "lost_default_noanswer", "lost_default_noworker"} {
		if !strings.Contains(mon, "`"+k+"`") {
			t.Errorf("MONITORING.md does not explain %s", k)
		}
	}
	for _, id := range wantLostIDs {
		if !strings.Contains(mon, id) {
			t.Errorf("MONITORING.md has no rule for %s", id)
		}
	}
	if !strings.Contains(al, "\n## LoST routing\n") {
		t.Error("ALARMS.md has no section on LoST routing")
	}
	i := strings.Index(al, "\n## LoST routing\n")
	if i < 0 {
		return
	}
	sec := al[i:]
	for _, w := range []string{"status.json", "30 s", "three", "10 minutes", "30 minutes", "aggregated", "unmapped-uri"} {
		if !strings.Contains(sec, w) {
			t.Errorf("the section on LoST routing does not say %q", w)
		}
	}
	for _, gone := range []string{"Not built yet:** shared-memory and worker saturation, 503"} {
		if strings.Contains(al, gone) {
			t.Errorf("ALARMS.md still says %q", gone)
		}
	}
	if strings.Contains(mon, "Nothing scrapes") || strings.Contains(strings.ToLower(mon), "planned") {
		t.Error("MONITORING.md still has a sentence of what is planned")
	}
}
