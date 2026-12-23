// SPDX-License-Identifier: AGPL-3.0-only

// Package metricshist keeps a short history of the SBC's own metrics in memory, for the charts of the Metrics page. Every Step the service gives the sampler
// what the metrics exporter just produced; the sampler keeps only the series the charts of the five dashboards need (an allowlist of metrics and of the one
// label each is split by), as gauges or, for a counter, as a rate per second. Two ring buffers hold each series: Step resolution for an hour (FinePoints)
// and 5-minute averages for a day (CoarsePoints). Nothing is written to disk: a restart starts the history empty.
//
// Memory is bounded: at most MaxSeries series of at most MaxLabelValues values for each metric, each (FinePoints+CoarsePoints) numbers of 8 bytes; see MaxBytes.
package metricshist

import (
	"errors"
	"math"
	"sort"
	"sync"
	"time"
)

const (
	// Step is the time between two samples.
	Step = 15 * time.Second
	// FinePoints is how many samples are kept at that resolution: an hour.
	FinePoints = 240
	// CoarsePoints is how many 5-minute averages are kept: a day.
	CoarsePoints = 288
	// coarseEvery is the samples in one coarse point.
	coarseEvery = 20
	// MaxSeries is the most series kept, whatever the metrics hold.
	MaxSeries = 256
	// MaxLabelValues is the most values of one label kept for one metric.
	MaxLabelValues = 32
)

// MaxBytes is the most memory the series take (the numbers; the maps and names come on top, a few tens of kilobytes).
func MaxBytes() int { return MaxSeries*(FinePoints+CoarsePoints)*8 + (FinePoints+CoarsePoints)*8 }

// Obs is one number of the exporter: a metric without a label (Label empty), or with the one label that matters, whose value is LabelValue.
type Obs struct {
	Name, Label, LabelValue string
	Value                   float64
	Counter                 bool
	// At is when a counter was read, for one that is read less often than it is sampled; zero is the time of the sample.
	At time.Time
}

type series struct {
	metric, lv string
	counter    bool
	fine       [FinePoints]float64
	coarse     [CoarsePoints]float64
	sum        float64
	n          int
	prev       float64
	prevT      time.Time
	hasPrev    bool
	rate       float64 // the rate between the last two readings
}

// Sampler is the history. It is safe for concurrent use.
type Sampler struct {
	mu      sync.Mutex
	ticks   int
	fineT   [FinePoints]int64
	coarseN int
	coarseT [CoarsePoints]int64
	series  map[string]*series
	texts   map[string]string
	// demoFine and demoCoarse are the times of the last point of the demo history in each ring (0: there is none); demoText the texts it made: see demo.go.
	demoFine, demoCoarse int64
	demoText             map[string]string
}

// New is an empty history.
func New() *Sampler {
	return &Sampler{series: map[string]*series{}, texts: map[string]string{}, demoText: map[string]string{}}
}

func id(metric, lv string) string { return metric + "\x00" + lv }

func nan() float64 { return math.NaN() }

func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

// SeriesCount is how many series are kept.
func (s *Sampler) SeriesCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.series)
}

// derive adds the series that are made from others: the share of the license in use, the limit (when there is one), the audit lag, "takes new calls" and
// the alarms in all.
func derive(obs []Obs) []Obs {
	plain := map[string]float64{}
	var alarms float64
	haveAlarms := false
	for _, o := range obs {
		if o.Label == "" && finite(o.Value) {
			plain[o.Name] = o.Value
		}
		if o.Name == "osbc_alarms_active" && o.Label == "severity" && finite(o.Value) && contains(severities, o.LabelValue) {
			alarms += o.Value
			haveAlarms = true
		}
	}
	var out []Obs
	if calls, ok := plain["osbc_calls_up"]; ok {
		if max, ok := plain["osbc_license_sessions_max"]; ok && max > 0 {
			out = append(out, Obs{Name: "osbc_license_use_percent", Value: 100 * calls / max}, Obs{Name: "osbc_license_limit", Value: max})
		}
	}
	if head, ok := plain["osbc_audit_forward_head"]; ok {
		if acked, ok := plain["osbc_audit_forward_acked"]; ok {
			out = append(out, Obs{Name: "osbc_audit_forward_lag", Value: math.Max(0, head-acked)})
		}
	}
	if q, ok := plain["osbc_signalling_quiesced"]; ok {
		out = append(out, Obs{Name: "osbc_takes_calls", Value: 1 - math.Min(1, math.Max(0, q))})
	}
	if haveAlarms {
		out = append(out, Obs{Name: "osbc_alarms_active_total", Value: alarms})
	}
	return out
}

// Add takes one sample at time t. What is not in the allowlist, a value that is not a number, and what would go over a cap is left out.
func (s *Sampler) Add(t time.Time, obs []Obs) {
	obs = append(append([]Obs(nil), obs...), derive(obs)...)
	s.mu.Lock()
	defer s.mu.Unlock()
	// the times grow: a clock that stepped back is held at one second after the last sample
	if s.ticks > 0 {
		if last := s.fineT[(s.ticks-1)%FinePoints]; t.Unix() <= last {
			t = time.Unix(last+1, 0)
		}
	}
	counts := map[string]int{}
	for _, se := range s.series {
		counts[se.metric]++
	}
	seen := map[string]Obs{}
	for _, o := range obs {
		if lbl, ok := textKeys[o.Name]; ok && o.Label == lbl && textRe.MatchString(o.LabelValue) {
			s.texts[o.Name] = o.LabelValue
		}
		tr := tracked[o.Name]
		if tr == nil || o.Label != tr.label || !finite(o.Value) {
			continue
		}
		if o.Label != "" {
			if !labelValueRe.MatchString(o.LabelValue) || (tr.values != nil && !tr.values[o.LabelValue]) {
				continue
			}
		} else if o.LabelValue != "" {
			continue
		}
		k := id(o.Name, o.LabelValue)
		if _, dup := seen[k]; dup {
			continue
		}
		if s.series[k] == nil {
			if len(s.series) >= MaxSeries || (counts[o.Name] >= MaxLabelValues && !tr.pinned[o.LabelValue]) {
				continue
			}
			se := &series{metric: o.Name, lv: o.LabelValue, counter: o.Counter}
			for i := range se.fine {
				se.fine[i] = nan()
			}
			for i := range se.coarse {
				se.coarse[i] = nan()
			}
			s.series[k] = se
			counts[o.Name]++
		} else if se := s.series[k]; se.counter != o.Counter { // a series the demo made, with a guess of what it is
			se.counter, se.hasPrev = o.Counter, false
		}
		seen[k] = o
	}
	pos := s.ticks % FinePoints
	s.fineT[pos] = t.Unix()
	for k, se := range s.series {
		v := nan()
		if o, ok := seen[k]; ok {
			raw, read := o.Value, t
			if !o.At.IsZero() {
				read = o.At
			}
			switch {
			case !se.counter:
				v = raw
			case se.hasPrev && read.Equal(se.prevT): // no new reading: the rate is still the last one
				v = se.rate
			default:
				// a rate per second; a counter that went down was reset (the service restarted): that interval is a gap
				if se.hasPrev {
					if dt := read.Sub(se.prevT).Seconds(); dt > 0 && raw >= se.prev {
						v = (raw - se.prev) / dt
					}
				}
				se.prev, se.prevT, se.hasPrev, se.rate = raw, read, true, v
			}
		} else {
			se.hasPrev = false
		}
		se.fine[pos] = v
		if finite(v) {
			se.sum += v
			se.n++
		}
	}
	s.ticks++
	if s.ticks%coarseEvery == 0 {
		cp := s.coarseN % CoarsePoints
		s.coarseT[cp] = t.Unix()
		for k, se := range s.series {
			if se.n > 0 {
				se.coarse[cp] = se.sum / float64(se.n)
			} else {
				se.coarse[cp] = nan()
			}
			se.sum, se.n = 0, 0
			if allNaN(se.fine[:]) && allNaN(se.coarse[:]) {
				delete(s.series, k)
			}
		}
		s.coarseN++
	}
}

func allNaN(a []float64) bool {
	for _, v := range a {
		if finite(v) {
			return false
		}
	}
	return true
}

// SeriesOut is one line of a chart: parallel lists of times (seconds since the epoch, growing) and values (null where there is none).
type SeriesOut struct {
	Name string     `json:"name"`
	T    []int64    `json:"t"`
	V    []*float64 `json:"v"`
}

// PanelOut is one chart or tile with its lines.
type PanelOut struct {
	ID     string      `json:"id"`
	Title  string      `json:"title"`
	Unit   string      `json:"unit"`
	Kind   string      `json:"kind"`
	Text   string      `json:"text,omitempty"`
	Series []SeriesOut `json:"series"`
}

// Result is the answer of Query.
type Result struct {
	Dashboard string `json:"dashboard"`
	Title     string `json:"title"`
	Range     string `json:"range"`
	Step      int    `json:"step_seconds"`
	Now       int64  `json:"now"`
	// DemoUntil is the time of the last point of the demo history (generic example numbers, not measured), when one is in the answer's day; absent otherwise.
	DemoUntil int64      `json:"demo_until,omitempty"`
	Panels    []PanelOut `json:"panels"`
}

// ErrUnknown says the dashboard or the range is not one that exists.
var ErrUnknown = errors.New("metricshist: unknown dashboard or range")

// Query is the history of one dashboard over "1h" (every sample of the last hour) or "24h" (5-minute averages of the last day), as of now.
func (s *Sampler) Query(uid, rng string, now time.Time) (*Result, error) {
	var dash *Dashboard
	for i := range dashboardSpecs {
		if dashboardSpecs[i].UID == uid {
			dash = &dashboardSpecs[i]
		}
	}
	var window time.Duration
	step := int(Step / time.Second)
	switch rng {
	case "1h":
		window = time.Hour
	case "24h":
		window, step = 24*time.Hour, int(Step/time.Second)*coarseEvery
	}
	if dash == nil || window == 0 {
		return nil, ErrUnknown
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	// the times of the points that are inside the window, oldest first, and where each is kept
	var ts []int64
	var idx []int
	from := now.Add(-window).Unix()
	if rng == "1h" {
		n := min(s.ticks, FinePoints)
		for i := s.ticks - n; i < s.ticks; i++ {
			if t := s.fineT[i%FinePoints]; t >= from {
				ts, idx = append(ts, t), append(idx, i%FinePoints)
			}
		}
	} else {
		n := min(s.coarseN, CoarsePoints)
		for i := s.coarseN - n; i < s.coarseN; i++ {
			if t := s.coarseT[i%CoarsePoints]; t >= from {
				ts, idx = append(ts, t), append(idx, i%CoarsePoints)
			}
		}
	}
	val := func(se *series, k int) float64 {
		if rng == "1h" {
			return se.fine[idx[k]]
		}
		return se.coarse[idx[k]]
	}
	var demo int64
	if u := max(s.demoFine, s.demoCoarse); u > 0 && u >= now.Add(-24*time.Hour).Unix() {
		demo = u
	}
	demoEnd := s.demoFine
	if rng != "1h" {
		demoEnd = s.demoCoarse
	}
	out := &Result{DemoUntil: demo, Dashboard: uid, Title: dash.Title, Range: rng, Step: step, Now: now.Unix(), Panels: make([]PanelOut, 0, len(dash.Panels))}
	for _, p := range dash.Panels {
		po := PanelOut{ID: p.ID, Title: p.Title, Unit: p.Unit, Kind: p.Kind, Series: []SeriesOut{}}
		if p.TextMetric != "" {
			po.Text = s.texts[p.TextMetric]
			if demo == 0 && po.Text != "" && po.Text == s.demoText[p.TextMetric] {
				po.Text = "" // the example word is not shown once the demo is not reported
			}
		}
		scale := p.Scale
		if scale == 0 {
			scale = 1
		}
		for _, l := range p.Lines {
			var matched []*series
			var names []string
			if l.Label == "" {
				if se := s.series[id(l.Metric, "")]; se != nil {
					matched, names = append(matched, se), append(names, l.Name)
				}
			} else if l.Values != nil && !l.Sum {
				for _, v := range l.Values {
					if se := s.series[id(l.Metric, v)]; se != nil {
						matched, names = append(matched, se), append(names, v)
					}
				}
			} else {
				var vs []string
				for _, se := range s.series {
					if se.metric == l.Metric && (l.Values == nil || contains(l.Values, se.lv)) {
						vs = append(vs, se.lv)
					}
				}
				sort.Strings(vs)
				for _, v := range vs {
					matched, names = append(matched, s.series[id(l.Metric, v)]), append(names, v)
				}
			}
			build := func(name string, from []*series) {
				so := SeriesOut{Name: name, T: []int64{}, V: []*float64{}}
				any := false
				for k := range ts {
					if p.Kind == "stat" && ts[k] <= demoEnd { // a tile is the state now, never an example number
						continue
					}
					sum, ok := 0.0, false
					for _, se := range from {
						if v := val(se, k); finite(v) {
							sum, ok = sum+v, true
						}
					}
					var pv *float64
					if ok {
						v := sum * scale
						pv, any = &v, true
					}
					so.T, so.V = append(so.T, ts[k]), append(so.V, pv)
				}
				if any {
					po.Series = append(po.Series, so)
				}
			}
			if l.Sum && len(matched) > 0 {
				build(l.Name, matched)
			} else {
				for i, se := range matched {
					build(names[i], []*series{se})
				}
			}
		}
		out.Panels = append(out.Panels, po)
	}
	return out, nil
}

func contains(a []string, v string) bool {
	for _, x := range a {
		if x == v {
			return true
		}
	}
	return false
}
