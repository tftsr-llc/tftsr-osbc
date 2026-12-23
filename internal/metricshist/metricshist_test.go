// SPDX-License-Identifier: AGPL-3.0-only

package metricshist

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/dashboards"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func at(n int) time.Time { return t0.Add(time.Duration(n) * Step) }

func gauge(name string, v float64) Obs { return Obs{Name: name, Value: v} }
func labelled(name, label, val string, v float64, c bool) Obs {
	return Obs{Name: name, Label: label, LabelValue: val, Value: v, Counter: c}
}

func panel(t *testing.T, r *Result, id string) PanelOut {
	t.Helper()
	for _, p := range r.Panels {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("no panel %q in %+v", id, r.Panels)
	return PanelOut{}
}

func values(s SeriesOut) []any {
	out := make([]any, len(s.V))
	for i, v := range s.V {
		if v == nil {
			out[i] = nil
		} else {
			out[i] = *v
		}
	}
	return out
}

func TestACounterIsShownAsARateAndAResetIsAGap(t *testing.T) {
	s := New()
	for i, v := range []float64{0, 15, 30, 5, 20} { // a reset between 30 and 5
		s.Add(at(i), []Obs{labelled("osbc_signalling_events_total", "kind", "cac_refused", v, true)})
	}
	r, err := s.Query("osbc-calls", "1h", at(4))
	if err != nil {
		t.Fatal(err)
	}
	ser := panel(t, r, "refused").Series
	if len(ser) != 1 || ser[0].Name != "cac_refused" {
		t.Fatalf("%+v", ser)
	}
	got := values(ser[0])
	want := []any{nil, 1.0, 1.0, nil, 1.0}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("point %d: %v, want %v (%v)", i, got[i], want[i], got)
		}
	}
}

// The state of the signalling service is published every 30 seconds and sampled every 15: a counter that grows evenly is an even rate, not one that jumps
// between zero and twice the rate.
func TestACounterReadLessOftenThanItIsSampledIsAnEvenRate(t *testing.T) {
	s := New()
	for i := 0; i < 8; i++ {
		read := i / 2 * 2 // published at every other sample
		s.Add(at(i), []Obs{{Name: "osbc_call_attempts_total", Value: float64(read) * 150, Counter: true, At: at(read)}})
	}
	r, err := s.Query("osbc-calls", "1h", at(7))
	if err != nil {
		t.Fatal(err)
	}
	got := values(panel(t, r, "attempts").Series[0])
	want := []any{nil, nil, 10.0, 10.0, 10.0, 10.0, 10.0, 10.0}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%v, want %v", got, want)
		}
	}
	// the service restarted: a gap, for as long as that reading is the last one, and then the rate again
	s.Add(at(8), []Obs{{Name: "osbc_call_attempts_total", Value: 0, Counter: true, At: at(8)}})
	s.Add(at(9), []Obs{{Name: "osbc_call_attempts_total", Value: 0, Counter: true, At: at(8)}})
	s.Add(at(10), []Obs{{Name: "osbc_call_attempts_total", Value: 60, Counter: true, At: at(10)}})
	r, _ = s.Query("osbc-calls", "1h", at(10))
	got = values(panel(t, r, "attempts").Series[0])
	if got[8] != nil || got[9] != nil || got[10] != 2.0 {
		t.Errorf("after a restart: %v", got[8:])
	}
}

func TestTheFineRingKeepsTheLastHourOnly(t *testing.T) {
	s := New()
	for i := 0; i < 300; i++ {
		s.Add(at(i), []Obs{gauge("osbc_calls_up", float64(i))})
	}
	r, _ := s.Query("osbc-overview", "1h", at(299))
	ser := panel(t, r, "calls").Series[0]
	if len(ser.T) != FinePoints || len(ser.V) != FinePoints {
		t.Fatalf("%d points", len(ser.T))
	}
	if ser.T[0] != at(60).Unix() || ser.T[FinePoints-1] != at(299).Unix() || *ser.V[FinePoints-1] != 299 {
		t.Errorf("%d..%d", ser.T[0], ser.T[len(ser.T)-1])
	}
	for i := 1; i < len(ser.T); i++ {
		if ser.T[i] <= ser.T[i-1] {
			t.Fatal("the times do not grow")
		}
	}
}

func TestTheDayIsFiveMinuteAverages(t *testing.T) {
	s := New()
	for i := 1; i <= 40; i++ {
		s.Add(at(i), []Obs{gauge("osbc_calls_up", float64(i))})
	}
	r, _ := s.Query("osbc-overview", "24h", at(40))
	ser := panel(t, r, "calls").Series[0]
	if len(ser.V) != 2 {
		t.Fatalf("%d points: %v", len(ser.V), values(ser))
	}
	// the first 5 minutes hold ticks 1..20 (the first 19 and the 20th that closes it); the mean of 1..20 is 10.5
	if *ser.V[0] != 10.5 || *ser.V[1] != 30.5 {
		t.Errorf("%v", values(ser))
	}
	if CoarsePoints != 288 || Step != 15*time.Second {
		t.Error("the sizes are pinned: 240 points of 15 s and 288 of 5 minutes")
	}
}

func TestPointsOlderThanTheRangeAreLeftOut(t *testing.T) {
	s := New()
	for i := 0; i < 10; i++ {
		s.Add(at(i), []Obs{gauge("osbc_calls_up", 1)})
	}
	r, _ := s.Query("osbc-overview", "1h", at(10).Add(2*time.Hour)) // the service stood still for two hours
	if got := panel(t, r, "calls").Series; len(got) != 0 {
		t.Errorf("%+v", got)
	}
	r, _ = s.Query("osbc-overview", "1h", at(10))
	if got := panel(t, r, "calls").Series; len(got) != 1 || len(got[0].T) != 10 {
		t.Errorf("%+v", got)
	}
}

func TestOnlyTheAllowlistIsKept(t *testing.T) {
	s := New()
	obs := []Obs{
		gauge("osbc_not_a_chart", 1),
		labelled("osbc_alarms_active", "severity", "critical", 2, false),
		labelled("osbc_alarms_active", "severity", "bogus", 9, false),
		labelled("osbc_alarms_active", "severity", `a"b`, 9, false),
		labelled("osbc_alarms_active", "other", "critical", 9, false), // not the label the chart splits on
		labelled("osbc_signalling_events_total", "kind", "has space", 1, true),
		labelled("osbc_signalling_events_total", "kind", strings.Repeat("k", 65), 1, true),
		{Name: "osbc_calls_up", Value: math.NaN()},
		{Name: "osbc_up", Value: math.Inf(1)},
	}
	s.Add(at(0), obs)
	if n := s.SeriesCount(); n != 2 { // the critical alarms, and their total
		t.Errorf("%d series kept", n)
	}
}

func TestSeriesAreCapped(t *testing.T) {
	s := New()
	for tick := 0; tick < 3; tick++ {
		var obs []Obs
		for i := 0; i < 500; i++ {
			obs = append(obs, labelled("osbc_signalling_events_total", "kind", "k"+strings.Repeat("x", i%40)+string(rune('a'+i%26))+string(rune('a'+i/26%26)), float64(tick), true))
		}
		s.Add(at(tick), obs)
	}
	if n := s.SeriesCount(); n > MaxLabelValues {
		t.Errorf("%d series of one metric, cap %d", n, MaxLabelValues)
	}
	if MaxSeries < 100 || MaxSeries > 512 {
		t.Errorf("MaxSeries %d", MaxSeries)
	}
	if b := MaxBytes(); b > 2<<20 {
		t.Errorf("the bound is %d bytes", b)
	}
}

func TestTheNumberOfPointsAnAnswerHoldsIsCapped(t *testing.T) {
	s := New()
	for i := 0; i < 1000; i++ {
		s.Add(at(i), []Obs{gauge("osbc_calls_up", 1)})
	}
	for _, rng := range []string{"1h", "24h"} {
		r, _ := s.Query("osbc-overview", rng, at(1000))
		for _, p := range r.Panels {
			for _, ser := range p.Series {
				if len(ser.T) > 288 || len(ser.T) != len(ser.V) {
					t.Errorf("%s %s: %d points", rng, p.ID, len(ser.T))
				}
			}
		}
	}
}

func TestADashboardOrARangeThatIsNotKnownIsRefused(t *testing.T) {
	s := New()
	for _, c := range [][2]string{{"nothing", "1h"}, {"", "1h"}, {"osbc-calls", ""}, {"osbc-calls", "7d"}, {"../x", "1h"}, {"osbc-calls", "1H"}} {
		if _, err := s.Query(c[0], c[1], t0); err == nil {
			t.Errorf("%q %q accepted", c[0], c[1])
		}
	}
}

func TestEveryShippedDashboardHasChartsAndEveryChartMirrorsAQuery(t *testing.T) {
	list, err := dashboards.List()
	if err != nil {
		t.Fatal(err)
	}
	got := Dashboards()
	if len(got) != len(list) {
		t.Fatalf("%d chart definitions for %d dashboards", len(got), len(list))
	}
	for i, d := range list {
		if got[i].UID != d.UID || got[i].Title != d.Title {
			t.Errorf("%d: %s %q does not match %s %q", i, got[i].UID, got[i].Title, d.UID, d.Title)
		}
		raw, ok := dashboards.Get(d.UID)
		if !ok {
			t.Fatal(d.UID)
		}
		if len(got[i].Panels) < 5 {
			t.Errorf("%s: %d panels", d.UID, len(got[i].Panels))
		}
		ids := map[string]bool{}
		for _, p := range got[i].Panels {
			if p.ID == "" || ids[p.ID] || p.Title == "" || p.Unit == "" || (p.Kind != "stat" && p.Kind != "line") {
				t.Errorf("%s: panel %+v", d.UID, p)
			}
			ids[p.ID] = true
			if !strings.Contains(string(raw), `"`+p.Title+`"`) && !p.Own {
				t.Errorf("%s: %q is not a panel of the Grafana dashboard", d.UID, p.Title)
			}
			for _, l := range p.Lines {
				if !derived[l.Metric] && !strings.Contains(string(raw), l.Metric) {
					t.Errorf("%s: %q charts %s, which the Grafana dashboard does not", d.UID, p.Title, l.Metric)
				}
			}
		}
	}
}

func TestDerivedSeries(t *testing.T) {
	s := New()
	s.Add(at(0), []Obs{gauge("osbc_calls_up", 25), gauge("osbc_license_sessions_max", 100), gauge("osbc_signalling_quiesced", 0),
		gauge("osbc_audit_forward_head", 10), gauge("osbc_audit_forward_acked", 7),
		labelled("osbc_alarms_active", "severity", "critical", 1, false), labelled("osbc_alarms_active", "severity", "minor", 2, false)})
	r, _ := s.Query("osbc-calls", "1h", at(0))
	if v := *panel(t, r, "license_use").Series[0].V[0]; v != 25 {
		t.Errorf("license use %v", v)
	}
	r, _ = s.Query("osbc-overview", "1h", at(0))
	if v := *panel(t, r, "takes_calls").Series[0].V[0]; v != 1 {
		t.Errorf("takes calls %v", v)
	}
	if v := *panel(t, r, "alarms_total").Series[0].V[0]; v != 3 {
		t.Errorf("alarms %v", v)
	}
	r, _ = s.Query("osbc-alarms", "1h", at(0))
	if v := *panel(t, r, "audit_lag").Series[0].V[0]; v != 3 {
		t.Errorf("lag %v", v)
	}
	// unlimited sessions (0) is no limit to chart
	s.Add(at(1), []Obs{gauge("osbc_calls_up", 25), gauge("osbc_license_sessions_max", 0)})
	r, _ = s.Query("osbc-calls", "1h", at(1))
	for _, ser := range panel(t, r, "calls_limit").Series {
		if ser.Name == "license limit" && ser.V[len(ser.V)-1] != nil {
			t.Errorf("a limit of 0 is charted: %v", values(ser))
		}
	}
}

func TestATextIsKeptAsTextAndCleaned(t *testing.T) {
	s := New()
	s.Add(at(0), []Obs{labelled("osbc_license_state", "state", "valid", 1, false), labelled("osbc_build_info", "version", "v1.2.3", 1, false)})
	r, _ := s.Query("osbc-overview", "1h", at(0))
	if got := panel(t, r, "license_state").Text; got != "valid" {
		t.Errorf("license %q", got)
	}
	if got := panel(t, r, "version").Text; got != "v1.2.3" {
		t.Errorf("version %q", got)
	}
	s.Add(at(1), []Obs{labelled("osbc_license_state", "state", "<script>alert(1)</script>", 1, false)})
	r, _ = s.Query("osbc-overview", "1h", at(1))
	if got := panel(t, r, "license_state").Text; got != "valid" { // not taken: the value stays what it was
		t.Errorf("%q", got)
	}
}

func TestASeriesThatIsGoneForADayLeaves(t *testing.T) {
	s := New()
	s.Add(at(0), []Obs{labelled("osbc_ha_peer_path_up", "path", "gone", 1, false), gauge("osbc_up", 1)})
	for i := 1; i < 400+CoarsePoints*20; i++ {
		s.Add(at(i), []Obs{gauge("osbc_up", 1)})
	}
	if n := s.SeriesCount(); n != 1 {
		t.Errorf("%d series", n)
	}
}

func TestTheStateFileIsNotNeeded(t *testing.T) {
	// a restart starts the history empty: a new sampler answers with panels and no series
	r, err := New().Query("osbc-overview", "1h", t0)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range r.Panels {
		if len(p.Series) != 0 {
			t.Errorf("%s has series", p.ID)
		}
	}
}

func TestAKindTheChartsNameIsKeptWhateverComesBeforeIt(t *testing.T) {
	s := New()
	var obs []Obs
	for i := 0; i < 40; i++ { // kinds the charts do not name, sorted before the one they do
		obs = append(obs, labelled("osbc_signalling_events_total", "kind", "a_kind_"+string(rune('a'+i/26))+string(rune('a'+i%26)), 1, true))
	}
	obs = append(obs, labelled("osbc_signalling_events_total", "kind", "tls_gate_refused_emergency", 1, true), labelled("osbc_signalling_events_total", "kind", "route_failover", 1, true))
	s.Add(at(0), obs)
	s.Add(at(1), []Obs{labelled("osbc_signalling_events_total", "kind", "tls_gate_refused_emergency", 16, true)})
	r, _ := s.Query("osbc-calls", "1h", at(1))
	found := false
	for _, ser := range panel(t, r, "refused_emergency").Series {
		found = found || ser.Name == "tls_gate_refused_emergency"
	}
	if !found {
		t.Error("a kind a chart names was left out by the cap")
	}
}

func TestAClockThatStepsBackDoesNotBreakTheOrder(t *testing.T) {
	s := New()
	for i := 0; i < 5; i++ {
		s.Add(at(10+i), []Obs{gauge("osbc_calls_up", 1)})
	}
	for i := 0; i < 5; i++ { // the clock went back by two minutes
		s.Add(at(i), []Obs{gauge("osbc_calls_up", 2)})
	}
	for _, rng := range []string{"1h", "24h"} {
		r, _ := s.Query("osbc-overview", rng, at(30))
		for _, ser := range panel(t, r, "calls").Series {
			for i := 1; i < len(ser.T); i++ {
				if ser.T[i] <= ser.T[i-1] {
					t.Fatalf("%s: times do not grow: %v", rng, ser.T)
				}
			}
		}
	}
}
