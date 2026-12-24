// SPDX-License-Identifier: AGPL-3.0-only

package metricshist

import (
	"math"
	"sort"
	"time"
)

// The demo history: generic example numbers that fill every chart of the five dashboards, so that an operator can see what the page looks like when it has a
// day of data (monitoring.demo_history, off by default). It lives only here, in the rings of the sampler: nothing else reads it (not the exporter, not the
// alarms), and the answer of Query says where it ends (Result.DemoUntil) so that the page can label it. The numbers are made by pure functions of the time
// (no clock, no random source), so the same moment always gives the same curve.

// demoLabels are the values of the labels whose lines name no values in the charts (any value is shown): the demo gives them these.
var demoLabels = map[string][]string{
	"osbc_tls_trunk_addresses_verified": {"demo-trunk-1", "demo-trunk-2"},
	"osbc_lost_requests_total":          {"found", "not_found", "timeout", "error"},
	"osbc_alarm_events_rejected_total":  {"demo-email", "demo-webhook"},
	"osbc_ha_peer_path_up":              {"link", "second"},
}

// demoTexts are what the two text tiles say while there is no real sample of them.
var demoTexts = map[string]string{"osbc_license_state": "example", "osbc_build_info": "example"}

type demoKey struct {
	metric, lv string
	counter    bool
}

// demoKeys lists every series the charts show, deterministically: a plain metric, each value a line names, and what demoLabels gives to a label with no names.
func demoKeys() []demoKey {
	seen := map[string]bool{}
	var out []demoKey
	add := func(metric, lv string) {
		if metric == "" || seen[id(metric, lv)] {
			return
		}
		seen[id(metric, lv)] = true
		out = append(out, demoKey{metric, lv, counterMetric(metric)})
	}
	for _, d := range dashboardSpecs {
		for _, p := range d.Panels {
			for _, l := range p.Lines {
				switch {
				case l.Label == "":
					add(l.Metric, "")
				case l.Values != nil:
					for _, v := range l.Values {
						add(l.Metric, v)
					}
				default:
					for _, v := range demoLabels[l.Metric] {
						add(l.Metric, v)
					}
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return id(out[i].metric, out[i].lv) < id(out[j].metric, out[j].lv) })
	return out
}

func counterMetric(m string) bool {
	return len(m) > 6 && m[len(m)-6:] == "_total" && m != "osbc_alarms_active_total"
}

// ---- the numbers

func splitmix(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

func keyHash(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h = (h ^ uint64(s[i])) * 1099511628211
	}
	return h
}

// noise is a repeatable number in [-1, 1] for a series at a time.
func noise(key string, t int64) float64 {
	//nolint:gosec // t is a time since the epoch: the conversion only mixes bits
	return float64(splitmix(keyHash(key)^uint64(t/int64(Step/time.Second)))>>11)/float64(1<<52) - 1
}

// wave is the daily shape in [0, 1]: low in the small hours, high in the early afternoon (UTC).
func wave(t int64) float64 {
	d := float64(((t%86400)+86400)%86400) / 86400
	return 0.5 + 0.5*math.Sin(2*math.Pi*(d-0.30))
}

type demoGen struct{ end int64 }

// in says whether t is in the window that starts ago seconds before the end of the demo and lasts for dur seconds.
func (g demoGen) in(t, ago, dur int64) bool { return t >= g.end-ago && t < g.end-ago+dur }

func (g demoGen) calls(t int64) float64 {
	return math.Round(20 + 40*wave(t) + 2*noise("calls", t))
}

func (g demoGen) alarm(sev string, t int64) float64 {
	h := int64(3600)
	switch sev {
	case "critical":
		if g.in(t, 7*h, 30*60) {
			return 1
		}
		return 0
	case "major":
		switch {
		case g.in(t, 6*h, 3*h):
			return 2
		case t >= g.end-14*h:
			return 1
		}
		return 0
	case "minor":
		if t >= g.end-9*h {
			return 3
		}
		return 2
	case "warning":
		if g.in(t, 20*h, 8*h) {
			return 4
		}
		return 3
	case "info":
		if t >= g.end-2*h {
			return 6
		}
		return 5
	}
	return 0
}

func (g demoGen) alarmsTotal(t int64) float64 {
	var n float64
	for _, s := range sevs {
		n += g.alarm(s, t)
	}
	return n
}

// burst is a rate that is v most of the time and boosted by factor inside two short windows of the demo.
func (g demoGen) rate(key string, t int64, base, factor float64) float64 {
	v := base * (0.4 + 0.6*math.Abs(noise(key, t)))
	if g.in(t, 15*3600, 600) || g.in(t, 4*3600, 420) {
		v *= factor
	}
	return v
}

func (g demoGen) value(metric, lv string, t int64) float64 {
	key := metric + "/" + lv
	const h = 3600
	switch metric {
	case "osbc_up", "osbc_signalling_up", "osbc_media_relay_up", "osbc_takes_calls", "osbc_signalling_status_available", "osbc_signalling_counters_available", "osbc_audit_forward_connected":
		return 1
	case "osbc_license_sessions_unlimited", "osbc_audit_forward_failing":
		return 0
	case "osbc_license_sessions_max", "osbc_license_limit":
		return 200
	case "osbc_calls_up":
		return g.calls(t)
	case "osbc_call_attempts_total": // calls of two minutes
		return g.calls(t) / 120 * (0.8 + 0.4*math.Abs(noise(key, t)))
	case "osbc_license_use_percent":
		return 100 * g.calls(t) / 200
	case "osbc_alarms_active":
		return g.alarm(lv, t)
	case "osbc_alarms_active_total":
		return g.alarmsTotal(t)
	case "osbc_alarms_unacknowledged":
		return math.Floor(g.alarmsTotal(t) / 4)
	case "osbc_alarm_events_pending":
		if g.in(t, 7*h, 90) || g.in(t, 3*h, 60) {
			return 3
		}
		return 0
	case "osbc_alarm_events_dropped_total":
		return 0
	case "osbc_alarm_events_rejected_total":
		if g.in(t, 7*h, 120) {
			return 1.0 / 15
		}
		return 0
	case "osbc_audit_forward_lag":
		if g.in(t, 11*h, 300) {
			return 12 * (1 - float64(t-(g.end-11*h))/300)
		}
		return 0
	case "osbc_signalling_memory_used_percent":
		return 41 + 6*math.Sin(2*math.Pi*float64(t)/(36*h)) + 0.4*noise(key, t)
	case "osbc_media_relay_ports_used_percent":
		return 8 + 6*wave(t) + 0.3*noise(key, t)
	case "osbc_signalling_restarts_total":
		if g.in(t, 17*h, int64(Step/time.Second)) {
			return 1.0 / 15
		}
		return 0
	case "osbc_signalling_status_age_seconds":
		return 1 + 1.5*math.Abs(noise(key, t))
	case "osbc_tls_trunk_addresses_verified":
		if lv == "demo-trunk-2" {
			return 3
		}
		return 2
	case "osbc_lost_requests_total":
		switch lv {
		case "found":
			return 0.05 + 0.4*wave(t)*(0.8+0.2*math.Abs(noise(key, t)))
		case "not_found":
			return 0.02 * (0.5 + 0.5*math.Abs(noise(key, t)))
		case "timeout":
			return 0.002 * math.Abs(noise(key, t))
		}
		return 0
	case "osbc_ha_active":
		if t >= g.end-9*h {
			return 1
		}
		return 0
	case "osbc_ha_term":
		return 7
	case "osbc_ha_peer_path_up":
		if lv == "second" && g.in(t, 5*h, 120) {
			return 0
		}
		return 1
	case "osbc_signalling_events_total":
		return g.event(lv, t)
	}
	return 0
}

// event is the rate per second of one counter of the signalling service: calls refused are rare and come in two bursts, emergency calls refused hardly at all.
func (g demoGen) event(kind string, t int64) float64 {
	key := "event/" + kind
	switch kind {
	case "cac_refused":
		return g.rate(key, t, 0.02, 15)
	case "cps_refused":
		return g.rate(key, t, 0.005, 12)
	case "rate_refused_source":
		return g.rate(key, t, 0.01, 10)
	case "rate_refused_global":
		return g.rate(key, t, 0.002, 8)
	case "tls_gate_refused":
		return g.rate(key, t, 0.004, 6)
	case "license_refused", "dns_refused":
		return 0
	case "cac_refused_emergency":
		if g.in(t, 4*3600, 420) {
			return 0.01
		}
		return 0
	case "emergency_admitted":
		return 0.01 + 0.05*wave(t)*(0.7+0.3*math.Abs(noise(key, t)))
	case "cac_exceeded_emergency":
		if g.in(t, 4*3600, 420) {
			return 0.02
		}
		return 0
	case "preempt_early":
		if g.in(t, 4*3600, 60) {
			return 0.02
		}
		return 0
	case "route_skipped":
		return 0.01 * (0.4 + 0.6*math.Abs(noise(key, t)))
	case "route_failover":
		return g.rate(key, t, 0.003, 10)
	}
	return 0
}

// sample is the demo number of a series at a time: a rate or a gauge, never below zero.
func (g demoGen) sample(metric, lv string, t int64) float64 {
	v := g.value(metric, lv, t)
	if v < 0 || math.IsNaN(v) {
		return 0
	}
	return v
}

// ---- the rings

type snap struct {
	fineT, coarseT []int64
	fine, coarse   map[string][]float64
}

// extract copies out what the rings hold, oldest first.
func (s *Sampler) extract() snap {
	nF, nC := min(s.ticks, FinePoints), min(s.coarseN, CoarsePoints)
	sn := snap{fineT: make([]int64, nF), coarseT: make([]int64, nC), fine: map[string][]float64{}, coarse: map[string][]float64{}}
	for i := 0; i < nF; i++ {
		sn.fineT[i] = s.fineT[(s.ticks-nF+i)%FinePoints]
	}
	for i := 0; i < nC; i++ {
		sn.coarseT[i] = s.coarseT[(s.coarseN-nC+i)%CoarsePoints]
	}
	for k, se := range s.series {
		f, c := make([]float64, nF), make([]float64, nC)
		for i := range f {
			f[i] = se.fine[(s.ticks-nF+i)%FinePoints]
		}
		for i := range c {
			c[i] = se.coarse[(s.coarseN-nC+i)%CoarsePoints]
		}
		sn.fine[k], sn.coarse[k] = f, c
	}
	return sn
}

// load writes a snapshot back into the rings from their start (the fine ring only when fine is true, the coarse ring only when coarse is true) and makes
// the tick count ticks (so that the 5-minute averages keep closing at the same samples).
func (s *Sampler) load(sn snap, fine, coarse bool, ticks, pad int) {
	if fine {
		s.fineT = [FinePoints]int64{}
		copy(s.fineT[pad:], sn.fineT)
		s.ticks = ticks
	}
	if coarse {
		s.coarseT = [CoarsePoints]int64{}
		copy(s.coarseT[:], sn.coarseT)
		s.coarseN = len(sn.coarseT)
	}
	for k, se := range s.series {
		if fine {
			for i := range se.fine {
				se.fine[i] = nan()
			}
			copy(se.fine[pad:], sn.fine[k])
		}
		if coarse {
			for i := range se.coarse {
				se.coarse[i] = nan()
			}
			copy(se.coarse[:], sn.coarse[k])
		}
	}
}

// prune drops the series that hold nothing.
func (s *Sampler) prune() {
	for k, se := range s.series {
		if allNaN(se.fine[:]) && allNaN(se.coarse[:]) {
			delete(s.series, k)
		}
	}
}

// admit says whether a series of the demo may be made: the same caps as for a real sample.
func (s *Sampler) admit(k demoKey) bool {
	tr := tracked[k.metric]
	if tr == nil || len(s.series) >= MaxSeries {
		return false
	}
	if k.lv != "" && (!labelValueRe.MatchString(k.lv) || (tr.values != nil && !tr.values[k.lv])) {
		return false
	}
	n := 0
	for _, se := range s.series {
		if se.metric == k.metric {
			n++
		}
	}
	return n < MaxLabelValues || tr.pinned[k.lv]
}

// DemoUntil is the time (seconds since the epoch) of the last point of the demo history that is still there, 0 when there is none.
func (s *Sampler) DemoUntil() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return max(s.demoFine, s.demoCoarse)
}

// SeedDemo fills the history with generic example numbers: for every chart of the five dashboards, a day of 5-minute averages and an hour of 15-second points
// that end at now, or, when real samples are already there, in front of the first of them (the real ones are kept as they are). A second call, while the
// demo is there, changes nothing. The real samples that come later follow on after the demo. DropDemo takes it out again.
func (s *Sampler) SeedDemo(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.demoFine != 0 || s.demoCoarse != 0 {
		return
	}
	sn := s.extract()
	nF, nC := len(sn.fineT), len(sn.coarseT)
	stepS := int64(Step / time.Second)
	// the demo fills what the rings have room for. The fine ring takes whole 5-minute groups, so that the tick count keeps the schedule of the averages.
	demoF := 0
	if s.ticks < FinePoints {
		demoF = (FinePoints - s.ticks) / coarseEvery * coarseEvery
	}
	demoC := CoarsePoints - nC
	baseF, baseC := now.Unix()+stepS, now.Unix()+stepS*coarseEvery
	if first := firstOf(sn); first > 0 {
		baseF, baseC = first, first
		if nF > 0 {
			baseF = sn.fineT[0]
		}
	}
	g := demoGen{end: now.Unix()}
	for _, k := range demoKeys() {
		if s.series[id(k.metric, k.lv)] == nil {
			if !s.admit(k) {
				continue
			}
			se := &series{metric: k.metric, lv: k.lv, counter: k.counter}
			for i := range se.fine {
				se.fine[i] = nan()
			}
			for i := range se.coarse {
				se.coarse[i] = nan()
			}
			s.series[id(k.metric, k.lv)] = se
			sn.fine[id(k.metric, k.lv)] = nanList(nF)
			sn.coarse[id(k.metric, k.lv)] = nanList(nC)
		}
	}
	fT, cT := make([]int64, demoF), make([]int64, demoC)
	for j := range fT {
		fT[j] = baseF - int64(demoF-j)*stepS
	}
	for j := range cT {
		cT[j] = baseC - int64(demoC-j)*stepS*coarseEvery
	}
	isDemo := map[string]demoKey{}
	for _, k := range demoKeys() {
		isDemo[id(k.metric, k.lv)] = k
	}
	out := snap{fineT: append(fT, sn.fineT...), coarseT: append(cT, sn.coarseT...), fine: map[string][]float64{}, coarse: map[string][]float64{}}
	for k := range s.series {
		dk, ok := isDemo[k]
		f, c := nanList(demoF), nanList(demoC)
		if ok {
			for j, t := range fT {
				f[j] = g.sample(dk.metric, dk.lv, t)
			}
			for j, t := range cT {
				var sum float64
				for m := 0; m < coarseEvery; m++ {
					sum += g.sample(dk.metric, dk.lv, t-int64(m)*stepS)
				}
				c[j] = sum / coarseEvery
			}
		}
		out.fine[k], out.coarse[k] = append(f, sn.fine[k]...), append(c, sn.coarse[k]...)
	}
	if demoF > 0 {
		s.load(out, true, false, demoF+s.ticks, 0)
		s.demoFine = fT[len(fT)-1]
	}
	if demoC > 0 {
		s.load(out, false, true, 0, 0)
		s.demoCoarse = cT[len(cT)-1]
	}
	if s.demoFine == 0 && s.demoCoarse == 0 {
		return
	}
	for m, v := range demoTexts {
		if _, ok := s.texts[m]; !ok {
			s.texts[m] = v
			s.demoText[m] = v
		}
	}
}

func nanList(n int) []float64 {
	a := make([]float64, n)
	for i := range a {
		a[i] = nan()
	}
	return a
}

// firstOf is the time of the oldest real point, 0 when there is none.
func firstOf(sn snap) int64 {
	var first int64
	for _, ts := range [][]int64{sn.fineT, sn.coarseT} {
		if len(ts) > 0 && (first == 0 || ts[0] < first) {
			first = ts[0]
		}
	}
	return first
}

// DropDemo takes the demo out of the history and keeps the real samples. It does nothing when there is no demo.
func (s *Sampler) DropDemo() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.demoFine == 0 && s.demoCoarse == 0 {
		return
	}
	sn := s.extract()
	keep := snap{fine: map[string][]float64{}, coarse: map[string][]float64{}}
	var fi, ci []int
	for i, t := range sn.fineT {
		if t > s.demoFine {
			fi = append(fi, i)
			keep.fineT = append(keep.fineT, t)
		}
	}
	for i, t := range sn.coarseT {
		if t > s.demoCoarse {
			ci = append(ci, i)
			keep.coarseT = append(keep.coarseT, t)
		}
	}
	for k := range s.series {
		var f, c []float64
		for _, i := range fi {
			f = append(f, sn.fine[k][i])
		}
		for _, i := range ci {
			c = append(c, sn.coarse[k][i])
		}
		keep.fine[k], keep.coarse[k] = f, c
	}
	// a ring that holds no example point is left as it is (its tick count keeps the schedule of the 5-minute averages); one that does is written again with
	// as many empty places in front as keep that schedule
	fineHas := s.demoFine != 0 && len(sn.fineT) > 0 && sn.fineT[0] <= s.demoFine
	coarseHas := s.demoCoarse != 0 && len(sn.coarseT) > 0 && sn.coarseT[0] <= s.demoCoarse
	pad := ((s.ticks-len(keep.fineT))%coarseEvery + coarseEvery) % coarseEvery
	if pad+len(keep.fineT) > FinePoints {
		pad = 0
	}
	if fineHas {
		s.load(keep, true, false, pad+len(keep.fineT), pad)
	}
	if coarseHas {
		s.load(keep, false, true, 0, 0)
	}
	s.prune()
	s.demoFine, s.demoCoarse = 0, 0
	for m, v := range s.demoText {
		if s.texts[m] == v {
			delete(s.texts, m)
		}
		delete(s.demoText, m)
	}
}
