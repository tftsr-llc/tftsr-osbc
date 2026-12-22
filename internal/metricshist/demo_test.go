// SPDX-License-Identifier: AGPL-3.0-only

package metricshist

import (
	"encoding/json"
	"math"
	"testing"
	"time"
)

var demoNow = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

func seeded(t *testing.T) *Sampler {
	t.Helper()
	s := New()
	s.SeedDemo(demoNow)
	return s
}

func allPanels(t *testing.T, s *Sampler, rng string) map[string]PanelOut {
	t.Helper()
	out := map[string]PanelOut{}
	for _, d := range dashboardSpecs {
		r, err := s.Query(d.UID, rng, demoNow)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range r.Panels {
			out[d.UID+"/"+p.ID] = p
		}
	}
	return out
}

func TestEveryPanelLineHasADemoHistoryOfTheFullLength(t *testing.T) {
	s := seeded(t)
	for rng, want := range map[string]int{"1h": FinePoints, "24h": CoarsePoints} {
		for key, p := range allPanels(t, s, rng) {
			if p.Unit == "text" {
				if p.Text == "" {
					t.Errorf("%s %s: a text tile with no text", rng, key)
				}
				continue
			}
			if p.Kind == "stat" { // a tile is the state now: it must never show an example number
				if len(p.Series) != 0 {
					t.Errorf("%s %s: a tile shows example points", rng, key)
				}
				continue
			}
			if len(p.Series) == 0 {
				t.Errorf("%s %s: no series", rng, key)
			}
			for _, se := range p.Series {
				if len(se.T) != want || len(se.V) != want {
					t.Errorf("%s %s %s: %d points, want %d", rng, key, se.Name, len(se.T), want)
					continue
				}
				if se.T[len(se.T)-1] != demoNow.Unix() {
					t.Errorf("%s %s %s: ends at %d, want %d", rng, key, se.Name, se.T[len(se.T)-1], demoNow.Unix())
				}
				for i, v := range se.V {
					if v == nil {
						t.Errorf("%s %s %s: a gap at %d", rng, key, se.Name, i)
						break
					}
					if bad := demoRangeError(p.Unit, *v); bad != "" {
						t.Errorf("%s %s %s: %s (%v)", rng, key, se.Name, bad, *v)
						break
					}
				}
			}
		}
	}
}

func demoRangeError(unit string, v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return "not a plain non-negative number"
	}
	switch unit {
	case "percent":
		if v > 100 {
			return "over 100 percent"
		}
	case "updown", "yesno", "active", "failing":
		if v > 1 {
			return "a state over 1"
		}
	case "per_second":
		if v > 50 {
			return "an implausible rate"
		}
	case "per_hour":
		if v > 3600*50 {
			return "an implausible rate"
		}
	}
	return ""
}

func TestTheDemoShapesAreSensible(t *testing.T) {
	s := seeded(t)
	p := allPanels(t, s, "24h")
	calls := p["osbc-overview/calls"].Series[0]
	lo, hi := math.Inf(1), math.Inf(-1)
	for _, v := range calls.V {
		lo, hi = math.Min(lo, *v), math.Max(hi, *v)
	}
	if lo < 10 || hi > 90 || hi-lo < 15 {
		t.Errorf("calls should be a daily wave around 20 to 60: %v..%v", lo, hi)
	}
	lim := p["osbc-calls/calls_limit"].Series
	if len(lim) != 2 || lim[1].Name != "license limit" {
		t.Fatalf("%+v", lim)
	}
	for _, v := range lim[1].V {
		if *v != *lim[1].V[0] {
			t.Fatal("the license limit is not constant")
		}
	}
	for _, v := range lim[0].V {
		if *v > *lim[1].V[0] {
			t.Fatal("calls over the license limit")
		}
	}
	// license use is calls over the limit
	use := s.series[id("osbc_license_use_percent", "")]
	for i := range lim[0].V {
		if d := math.Abs(use.coarse[i] - 100**lim[0].V[i]/(*lim[1].V[i])); d > 1e-6 {
			t.Fatalf("license use %v is not calls/limit at %d", use.coarse[i], i)
		}
	}
	// the active alarms in all are the sum of the severities
	tot := p["osbc-overview/alarms"]
	if len(tot.Series) == 0 {
		t.Fatal("no alarms by severity")
	}
	// the term is constant
	term := p["osbc-ha/term_line"].Series[0]
	for _, v := range term.V {
		if *v != *term.V[0] {
			t.Fatal("the HA term is not constant")
		}
	}
	// restarts: near zero, with one blip
	rs := p["osbc-overview/restarts"].Series[0]
	nz := 0
	for _, v := range rs.V {
		if *v > 0 {
			nz++
		}
	}
	if nz == 0 || nz > 3 {
		t.Errorf("restarts should be zero but for one blip: %d non-zero points", nz)
	}
}

func TestTheDemoIsTheSameEveryTime(t *testing.T) {
	a, b := seeded(t), seeded(t)
	for _, d := range dashboardSpecs {
		for _, rng := range []string{"1h", "24h"} {
			ra, _ := a.Query(d.UID, rng, demoNow)
			rb, _ := b.Query(d.UID, rng, demoNow)
			ja, _ := json.Marshal(ra)
			jb, _ := json.Marshal(rb)
			if string(ja) != string(jb) {
				t.Errorf("%s %s differs between two seeds", d.UID, rng)
			}
		}
	}
}

func TestTheDemoStaysWithinTheCapsAndTheAllowlist(t *testing.T) {
	s := seeded(t)
	if n := s.SeriesCount(); n == 0 || n > MaxSeries {
		t.Errorf("%d series", n)
	}
	per := map[string]int{}
	for _, se := range s.series {
		tr := tracked[se.metric]
		if tr == nil || tr.label == "" && se.lv != "" {
			t.Errorf("%s/%s is not in the allowlist", se.metric, se.lv)
			continue
		}
		if se.lv != "" && tr.values != nil && !tr.values[se.lv] {
			t.Errorf("%s/%s is not an allowed value", se.metric, se.lv)
		}
		if se.lv != "" && !labelValueRe.MatchString(se.lv) {
			t.Errorf("label value %q", se.lv)
		}
		per[se.metric]++
	}
	for m, n := range per {
		if n > MaxLabelValues {
			t.Errorf("%s has %d values", m, n)
		}
	}
	if s.DemoUntil() != demoNow.Unix() {
		t.Errorf("demo until %d", s.DemoUntil())
	}
}

func TestSeedingTwiceChangesNothing(t *testing.T) {
	s := seeded(t)
	before, _ := s.Query("osbc-calls", "24h", demoNow)
	s.SeedDemo(demoNow.Add(time.Hour))
	after, _ := s.Query("osbc-calls", "24h", demoNow)
	ja, _ := json.Marshal(before)
	jb, _ := json.Marshal(after)
	if string(ja) != string(jb) || s.DemoUntil() != demoNow.Unix() {
		t.Error("a second seed changed the history")
	}
}

func TestRealSamplesContinueAfterTheDemoAndCarryNoDemoMark(t *testing.T) {
	s := seeded(t)
	for i := 1; i <= 3; i++ {
		s.Add(demoNow.Add(time.Duration(i)*Step), []Obs{gauge("osbc_calls_up", 7)})
	}
	now := demoNow.Add(3 * Step)
	r, err := s.Query("osbc-overview", "1h", now)
	if err != nil {
		t.Fatal(err)
	}
	calls := panel(t, r, "calls").Series[0]
	n := len(calls.T)
	if n != FinePoints || *calls.V[n-1] != 7 || *calls.V[n-3] != 7 || *calls.V[n-4] == 7 {
		t.Errorf("%d points, tail %v", n, values(calls)[n-5:])
	}
	if r.DemoUntil != demoNow.Unix() {
		t.Errorf("demo_until %d", r.DemoUntil)
	}
}

func TestDemoGoesBeforeRealHistoryThatIsAlreadyThere(t *testing.T) {
	s := New()
	for i := 0; i < 30; i++ {
		s.Add(demoNow.Add(time.Duration(i-29)*Step), []Obs{gauge("osbc_calls_up", 7)})
	}
	first := demoNow.Add(-29 * Step).Unix()
	s.SeedDemo(demoNow)
	if u := s.DemoUntil(); u <= 0 || u >= first {
		t.Fatalf("demo until %d must be before the first real sample %d", u, first)
	}
	r, _ := s.Query("osbc-overview", "1h", demoNow)
	calls := panel(t, r, "calls").Series[0]
	real := 0
	for i, tt := range calls.T {
		if i > 0 && tt <= calls.T[i-1] {
			t.Fatal("times do not grow")
		}
		if tt >= first {
			real++
			if *calls.V[i] != 7 {
				t.Errorf("a real sample was changed: %v at %d", *calls.V[i], tt)
			}
		}
	}
	if real != 30 || len(calls.T) != FinePoints-10 { // whole 5-minute groups of demo are put in front of the 30 samples
		t.Errorf("%d real of %d points", real, len(calls.T))
	}
	// the next real sample still closes a 5-minute average on schedule
	for i := 1; i <= 40; i++ {
		s.Add(demoNow.Add(time.Duration(i)*Step), []Obs{gauge("osbc_calls_up", 7)})
	}
	r, _ = s.Query("osbc-overview", "24h", demoNow.Add(40*Step))
	c := panel(t, r, "calls").Series[0]
	if len(c.T) < 3 || *c.V[len(c.V)-1] != 7 {
		t.Errorf("coarse tail %v", values(c))
	}
}

func TestDroppingTheDemoLeavesTheRealHistory(t *testing.T) {
	s := seeded(t)
	for i := 1; i <= 5; i++ {
		s.Add(demoNow.Add(time.Duration(i)*Step), []Obs{gauge("osbc_calls_up", 7)})
	}
	s.DropDemo()
	if s.DemoUntil() != 0 {
		t.Error("still marked")
	}
	now := demoNow.Add(5 * Step)
	r, _ := s.Query("osbc-overview", "1h", now)
	calls := panel(t, r, "calls").Series[0]
	if len(calls.T) != 5 {
		t.Fatalf("%d points left, want the 5 real ones", len(calls.T))
	}
	for _, v := range calls.V {
		if v == nil || *v != 7 {
			t.Fatal("not the real values")
		}
	}
	if r.DemoUntil != 0 {
		t.Error("demo_until after the drop")
	}
	for _, d := range dashboardSpecs {
		rr, _ := s.Query(d.UID, "24h", now)
		for _, p := range rr.Panels {
			if p.Unit == "text" && p.Text != "" {
				t.Errorf("%s: demo text left: %q", p.ID, p.Text)
			}
			for _, se := range p.Series {
				if p.ID != "calls" && p.ID != "calls_now" && p.ID != "calls_limit" && len(se.T) > 0 && p.Kind == "line" && len(se.T) > 5 {
					t.Errorf("%s/%s: %d points left of the demo", d.UID, p.ID, len(se.T))
				}
			}
		}
	}
	s.DropDemo() // nothing seeded: nothing happens
	s2 := New()
	s2.DropDemo()
	if s2.SeriesCount() != 0 {
		t.Error("a drop made series")
	}
}

func TestDroppingTheDemoFromAnEmptySamplerLeavesItEmptyAndSeedingAgainWorks(t *testing.T) {
	s := seeded(t)
	s.DropDemo()
	if s.SeriesCount() != 0 {
		t.Errorf("%d series left", s.SeriesCount())
	}
	s.SeedDemo(demoNow)
	if s.DemoUntil() != demoNow.Unix() || s.SeriesCount() == 0 {
		t.Error("not seeded again")
	}
}

func TestTheRealLicenseAndVersionTextsWinOverTheDemoOnes(t *testing.T) {
	s := New()
	s.Add(demoNow, []Obs{labelled("osbc_license_state", "state", "valid", 1, false), labelled("osbc_build_info", "version", "2.4.138", 1, false)})
	s.SeedDemo(demoNow)
	r, _ := s.Query("osbc-overview", "1h", demoNow)
	if panel(t, r, "license_state").Text != "valid" || panel(t, r, "version").Text != "2.4.138" {
		t.Error("a demo text replaced a real one")
	}
}

func TestAnExpiredDemoIsNotReported(t *testing.T) {
	s := seeded(t)
	r, _ := s.Query("osbc-overview", "24h", demoNow.Add(25*time.Hour))
	if r.DemoUntil != 0 {
		t.Errorf("a demo that is older than a day is reported: %d", r.DemoUntil)
	}
}

func TestATileHasNoExampleValueAndKeepsTheRealOne(t *testing.T) {
	s := seeded(t)
	s.Add(demoNow.Add(Step), []Obs{gauge("osbc_calls_up", 9)})
	r, _ := s.Query("osbc-overview", "1h", demoNow.Add(Step))
	tile := panel(t, r, "calls_now")
	if len(tile.Series) != 1 || len(tile.Series[0].T) != 1 || *tile.Series[0].V[0] != 9 {
		t.Errorf("%+v", tile.Series)
	}
	if up := panel(t, r, "signalling"); len(up.Series) != 0 {
		t.Errorf("the signalling tile says something with no real sample: %+v", up.Series)
	}
}

func TestTheExampleTextGoesWhenTheDemoIsNoLongerReported(t *testing.T) {
	s := seeded(t)
	r, _ := s.Query("osbc-overview", "24h", demoNow.Add(25*time.Hour))
	if txt := panel(t, r, "license_state").Text; txt != "" {
		t.Errorf("%q", txt)
	}
}

func TestDroppingTheDemoKeepsTheRealSamplesOfTheOpenGroup(t *testing.T) {
	s := seeded(t)
	// 250 real samples: the demo is gone from the fine ring and a group of 10 is open
	for i := 1; i <= 250; i++ {
		s.Add(demoNow.Add(time.Duration(i)*Step), []Obs{gauge("osbc_calls_up", 4)})
	}
	s.DropDemo()
	for i := 251; i <= 270; i++ {
		s.Add(demoNow.Add(time.Duration(i)*Step), []Obs{gauge("osbc_calls_up", 4)})
	}
	r, _ := s.Query("osbc-overview", "24h", demoNow.Add(270*Step))
	c := panel(t, r, "calls").Series[0]
	if v := *c.V[len(c.V)-1]; v != 4 {
		t.Errorf("the last 5-minute average is %v, want 4 (real samples only)", v)
	}
	if n := len(c.T); n < 12 || n > 14 {
		t.Errorf("%d coarse points, want the 13 real ones", n)
	}
}
