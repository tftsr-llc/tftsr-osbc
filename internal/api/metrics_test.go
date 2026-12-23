// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

var (
	promName     = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	promSampleRe = regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(.*)\})? (-?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?)$`)
	promLabel    = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*="([^"\\\n]|\\\\|\\"|\\n)*"$`)
)

// parseProm is a strict reader of the text exposition format (0.0.4): every sample belongs to a family that was declared with HELP and TYPE
// before it, a series appears once, names and labels are well formed. It returns the samples by "name{labels}".
func parseProm(t *testing.T, text string) map[string]string {
	t.Helper()
	if !strings.HasSuffix(text, "\n") {
		t.Error("the exposition does not end with a newline")
	}
	typed, helped := map[string]string{}, map[string]bool{}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "# HELP "):
			f := strings.Fields(line)
			if len(f) < 4 || !promName.MatchString(f[2]) {
				t.Errorf("bad HELP: %q", line)
			}
			helped[f[2]] = true
		case strings.HasPrefix(line, "# TYPE "):
			f := strings.Fields(line)
			if len(f) != 4 || !promName.MatchString(f[2]) || (f[3] != "gauge" && f[3] != "counter" && f[3] != "histogram") {
				t.Errorf("bad TYPE: %q", line)
			}
			if _, dup := typed[f[2]]; dup {
				t.Errorf("a family is declared twice: %s", f[2])
			}
			typed[f[2]] = f[3]
		case line == "" || strings.HasPrefix(line, "#"):
			t.Errorf("unexpected line %q", line)
		default:
			m := promSampleRe.FindStringSubmatch(line)
			if m == nil {
				t.Errorf("bad sample: %q", line)
				continue
			}
			fam := m[1]
			if typed[fam] == "" { // the series of a histogram
				for _, suf := range []string{"_bucket", "_sum", "_count"} {
					if b, ok := strings.CutSuffix(fam, suf); ok && typed[b] == "histogram" {
						fam = b
					}
				}
			}
			if typed[fam] == "" || !helped[fam] {
				t.Errorf("a sample before its HELP and TYPE: %q", line)
			}
			if m[3] != "" {
				for _, l := range splitLabels(m[3]) {
					if !promLabel.MatchString(l) {
						t.Errorf("bad label %q in %q", l, line)
					}
				}
			}
			key := m[1] + m[2]
			if _, dup := out[key]; dup {
				t.Errorf("a series twice: %s", key)
			}
			out[key] = m[4]
		}
	}
	return out
}

// splitLabels splits `a="x",b="y"` at the commas outside quotes.
func splitLabels(s string) []string {
	var out []string
	in, esc, start := false, false, 0
	for i, r := range s {
		switch {
		case esc:
			esc = false
		case r == '\\':
			esc = true
		case r == '"':
			in = !in
		case r == ',' && !in:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

func metricsHarness(t *testing.T) (*harness, *alarm.Engine, *sigstatus.Status) {
	t.Helper()
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	st := &sigstatus.Status{Version: 1, Time: time.Now(), Kamailio: sigstatus.Service{Present: true, Active: true, State: "active", Restarts: 2},
		Relay: sigstatus.Service{Present: true, Active: true, State: "active"}, CountersOK: true,
		Counters: map[string]int64{"cac_refused": 4, "emergency_refused_cap": 1, "tls_gate_refused": 2}, TLSKnown: true, TLSOK: []string{"pbx|203.0.113.5:5061", "pbx|203.0.113.6:5061"}}
	h := newHarnessWith(t, func(d *Deps) {
		d.Alarms = e
		d.Signalling = func() (sigstatus.Status, error) { return *st, nil }
		d.TLSTrunks = func() []string { return []string{"pbx", "carrier"} }
		d.License = func() LicenseStatus {
			return LicenseStatus{State: "grace", Edition: "business", MaxSessions: 100, Expires: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), GraceEnds: time.Date(2027, 1, 30, 0, 0, 0, 0, time.UTC)}
		}
		d.AuditForward = func() ForwardStatus { return ForwardStatus{Acked: 10, Head: 12, Connected: true} }
	})
	return h, e, st
}

func TestTheMetricsAreTheExpositionFormatForWhoMaySeeTheStatus(t *testing.T) {
	h, e, _ := metricsHarness(t)
	_ = e.Raise("license.grace", "", "")
	_ = e.Raise("trunk.tls", "carrier", "")
	_ = e.Ack(1, "alice")
	r := h.do("GET", "/v1/metrics", h.login("vera"), nil)
	if r.status != 200 || r.header.Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v", r.status, r.header)
	}
	m := parseProm(t, string(r.body))
	for key, want := range map[string]string{
		`osbc_up`:                                                          "1",
		`osbc_build_info{version="test"}`:                                  "1",
		`osbc_alarms_active{severity="critical"}`:                          "1",
		`osbc_alarms_active{severity="major"}`:                             "1",
		`osbc_alarms_active{severity="minor"}`:                             "0",
		`osbc_alarms_unacknowledged`:                                       "1",
		`osbc_alarm_active{id="license.grace",key="",severity="critical"}`: "1",
		`osbc_alarm_active{id="trunk.tls",key="carrier",severity="major"}`: "1",
		`osbc_license_state{state="grace"}`:                                "1",
		`osbc_license_sessions_max`:                                        "100",
		`osbc_audit_forward_acked`:                                         "10",
		`osbc_audit_forward_head`:                                          "12",
		`osbc_audit_forward_connected`:                                     "1",
		`osbc_audit_forward_failing`:                                       "0",
		`osbc_signalling_status_available`:                                 "1",
		`osbc_signalling_up`:                                               "1",
		`osbc_media_relay_up`:                                              "1",
		`osbc_signalling_restarts_total`:                                   "2",
		`osbc_signalling_events_total{kind="cac_refused"}`:                 "4",
		`osbc_signalling_events_total{kind="tls_gate_refused"}`:            "2",
		`osbc_tls_trunk_addresses_verified{trunk="pbx"}`:                   "2",
		`osbc_tls_trunk_addresses_verified{trunk="carrier"}`:               "0",
	} {
		if m[key] != want {
			t.Errorf("%s = %q, want %q", key, m[key], want)
		}
	}
	for _, key := range []string{"osbc_license_expires_timestamp_seconds", "osbc_license_grace_ends_timestamp_seconds"} {
		if _, err := strconv.ParseInt(m[key], 10, 64); err != nil {
			t.Errorf("%s = %q", key, m[key])
		}
	}
	if r := h.do("GET", "/v1/metrics", "", nil); r.status != 401 {
		t.Errorf("anonymous: %d", r.status)
	}
	if r := h.do("GET", "/v1/metrics", h.login("ada"), nil); r.status != 403 { // an auditor does not see the status
		t.Errorf("auditor: %d", r.status)
	}
}

func TestTheMetricsSayWhatIsNotKnown(t *testing.T) {
	h, _, st := metricsHarness(t)
	st.Kamailio.Active = false
	st.CountersOK, st.TLSKnown = false, false
	st.Counters, st.TLSOK = nil, nil
	m := parseProm(t, string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body))
	if m[`osbc_signalling_up`] != "0" || m[`osbc_signalling_counters_available`] != "0" {
		t.Errorf("%v", m)
	}
	for k := range m {
		if strings.HasPrefix(k, "osbc_signalling_events_total") || strings.HasPrefix(k, "osbc_tls_trunk_addresses_verified") {
			t.Errorf("a table that could not be read is shown as numbers: %s", k)
		}
	}
	// no engine, no status: only what the service knows itself
	bare := newHarness(t)
	m = parseProm(t, string(bare.do("GET", "/v1/metrics", bare.login("vera"), nil).body))
	if m["osbc_up"] != "1" || m["osbc_signalling_status_available"] != "" {
		t.Errorf("%v", m)
	}
}

func TestTheMetricsRouteIsInTheDocument(t *testing.T) {
	h := newHarness(t)
	doc := string(h.do("GET", "/v1/openapi.json", "", nil).body)
	if !strings.Contains(doc, `"/v1/metrics"`) || !strings.Contains(doc, "text/plain") {
		t.Error("the route or its content type is not in the OpenAPI document")
	}
}

// The Grafana dashboard that ships (docs/grafana/osbc-dashboard.json) asks only for metrics that the service exposes: a rename of a metric
// fails here instead of leaving a panel empty.
func TestTheGrafanaDashboardUsesOnlyMetricsThatExist(t *testing.T) {
	h, e, _ := metricsHarness(t)
	_ = e.Raise("license.grace", "", "")
	m := parseProm(t, string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body))
	families := map[string]bool{}
	for k := range m {
		name, _, _ := strings.Cut(k, "{")
		families[name] = true
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "grafana", "osbc-dashboard.json"))
	if err != nil {
		t.Fatal(err)
	}
	var dash struct {
		Panels []struct {
			Title   string `json:"title"`
			Targets []struct {
				Expr string `json:"expr"`
			} `json:"targets"`
		} `json:"panels"`
	}
	if err := json.Unmarshal(b, &dash); err != nil {
		t.Fatal(err)
	}
	if len(dash.Panels) < 10 {
		t.Fatalf("%d panels", len(dash.Panels))
	}
	use := regexp.MustCompile(`osbc_[a-z_]+`)
	for _, p := range dash.Panels {
		for _, tg := range p.Targets {
			names := use.FindAllString(tg.Expr, -1)
			if len(names) == 0 {
				t.Errorf("panel %q has a query with no metric: %q", p.Title, tg.Expr)
			}
			for _, n := range names {
				if !families[n] {
					t.Errorf("panel %q asks for %s, which the service does not expose", p.Title, n)
				}
			}
		}
	}
}

// docs/MONITORING.md lists every metric: a test fails when a metric is added or renamed and the manual is not.
func TestEveryMetricIsInTheManual(t *testing.T) {
	h, e, _ := metricsHarness(t)
	_ = e.Raise("license.grace", "", "")
	text := string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body)
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "MONITORING.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	for _, line := range strings.Split(text, "\n") {
		if name, ok := strings.CutPrefix(line, "# TYPE "); ok {
			name, typ, _ := strings.Cut(name, " ")
			if !strings.Contains(doc, "| `"+name+"` | "+typ+" |") {
				t.Errorf("the manual has no row for %s (%s)", name, typ)
			}
		}
	}
}

// The example alert for refused emergency calls matches exactly the counters the service itself treats as refusals, not the counter of the
// calls it let through.
func TestTheExampleAlertForRefusedEmergencyCallsNamesTheRefusalCounters(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "MONITORING.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	want := `kind=~"` + strings.Join(emergencyCounters, "|") + `"`
	if !strings.Contains(doc, want) {
		t.Errorf("the alert does not name %q", want)
	}
	if strings.Contains(doc, `.*emergency.*`) {
		t.Error("the alert matches emergency_admitted too, and pages on every emergency call that gets through")
	}
}

// The metrics as line protocol: one point for each series, the metric's name as the measurement, its labels and the host as tags, the number as
// the field "value", one timestamp.
func TestTheMetricsAreAlsoLineProtocolForInfluxDB(t *testing.T) {
	h, e, _ := metricsHarness(t)
	_ = e.Raise("trunk.tls", "carrier", "")
	lines := strings.Split(strings.TrimSuffix(string(h.srv.InfluxMetrics("sbc1")), "\n"), "\n")
	line := regexp.MustCompile(`^[a-z_]+(,[a-z_]+=[^ ,=]+)* value=-?[0-9]+i [0-9]{19}$`)
	seen := map[string]bool{}
	stamps := map[string]bool{}
	for _, l := range lines {
		if !line.MatchString(l) {
			t.Errorf("not a point: %q", l)
		}
		if seen[strings.Fields(l)[0]] {
			t.Errorf("a series twice: %q", l)
		}
		seen[strings.Fields(l)[0]] = true
		stamps[l[strings.LastIndex(l, " ")+1:]] = true
		if !strings.Contains(strings.Fields(l)[0], ",host=sbc1") {
			t.Errorf("a point without the host tag: %q", l)
		}
	}
	if len(stamps) != 1 {
		t.Errorf("%d timestamps", len(stamps))
	}
	if !seen[`osbc_alarm_active,host=sbc1,id=trunk.tls,key=carrier,severity=major`] {
		t.Errorf("the alarm is not a point: %v", seen)
	}
}

// The metrics as an OTLP metrics request in JSON: gauges and cumulative monotonic sums, 64-bit values as strings, the labels as attributes.
func TestTheMetricsAreAlsoAnOTLPMetricsRequest(t *testing.T) {
	h, e, _ := metricsHarness(t)
	_ = e.Raise("license.grace", "", "")
	var doc struct {
		ResourceMetrics []struct {
			Resource struct {
				Attributes []struct {
					Key   string
					Value map[string]string
				}
			}
			ScopeMetrics []struct {
				Metrics []struct {
					Name  string
					Gauge *struct {
						DataPoints []struct {
							Attributes []struct {
								Key   string
								Value map[string]string
							}
							TimeUnixNano string
							AsInt        string
						}
					}
					Sum *struct {
						AggregationTemporality int
						IsMonotonic            bool
						DataPoints             []struct {
							StartTimeUnixNano string
							AsInt             string
						}
					}
				}
			}
		}
	}
	if err := json.Unmarshal(h.srv.OTLPMetrics("sbc1"), &doc); err != nil {
		t.Fatal(err)
	}
	rm := doc.ResourceMetrics[0]
	host := ""
	for _, a := range rm.Resource.Attributes {
		if a.Key == "host.name" {
			host = a.Value["stringValue"]
		}
	}
	if host != "sbc1" {
		t.Errorf("host %q", host)
	}
	gauges, sums := 0, 0
	for _, m := range rm.ScopeMetrics[0].Metrics {
		switch {
		case m.Gauge != nil:
			gauges++
			for _, p := range m.Gauge.DataPoints {
				if _, err := strconv.ParseInt(p.AsInt, 10, 64); err != nil || len(p.TimeUnixNano) != 19 {
					t.Errorf("%s: %+v", m.Name, p)
				}
			}
		case m.Sum != nil:
			sums++
			if m.Sum.AggregationTemporality != 2 || !m.Sum.IsMonotonic || len(m.Sum.DataPoints) == 0 {
				t.Errorf("%s: %+v", m.Name, m.Sum)
				continue
			}
			// the counters this process keeps start when it did; those of the signalling service and of systemd start at a time it does not know
			own := m.Name == "osbc_alarm_events_dropped_total" || m.Name == "osbc_alarm_events_rejected_total"
			if (m.Sum.DataPoints[0].StartTimeUnixNano != "") != own {
				t.Errorf("%s: start time %q (own counter: %v)", m.Name, m.Sum.DataPoints[0].StartTimeUnixNano, own)
			}
		default:
			t.Errorf("%s is neither a gauge nor a sum", m.Name)
		}
		if !strings.HasPrefix(m.Name, "osbc_") {
			t.Errorf("name %q", m.Name)
		}
	}
	if gauges < 10 || sums < 2 {
		t.Errorf("%d gauges, %d sums", gauges, sums)
	}
}

// The count of call attempts is a metric of its own with no label: it is no refusal, and would drown those in a chart of the events.
func TestTheCallAttemptsAreAMetricOfTheirOwnWithNoLabel(t *testing.T) {
	h, _, st := metricsHarness(t)
	st.Counters["call_attempts"] = 0
	read := func() map[string]string {
		return parseProm(t, string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body))
	}
	if m := read(); m["osbc_call_attempts_total"] != "0" {
		t.Errorf("no call yet is 0: %q", m["osbc_call_attempts_total"])
	}
	st.Counters["call_attempts"] = 1234
	m := read()
	if m["osbc_call_attempts_total"] != "1234" {
		t.Errorf("%q", m["osbc_call_attempts_total"])
	}
	if _, twice := m[`osbc_signalling_events_total{kind="call_attempts"}`]; twice {
		t.Error("the attempts are among the events too")
	}
	// a signalling service that runs the configuration of an older release does not count them: not known is not 0
	delete(st.Counters, "call_attempts")
	if m := read(); m["osbc_call_attempts_total"] != "" {
		t.Errorf("not counted, but shown as %q", m["osbc_call_attempts_total"])
	}
}

// The history takes the counters at the time they were read, not at the time it samples.
func TestTheHistoryKnowsWhenTheCountersWereRead(t *testing.T) {
	h, _, st := metricsHarness(t)
	st.Counters["call_attempts"] = 7
	p := h.srv.collectMetrics(time.Now())
	found := 0
	for _, f := range p.fams {
		if f.name == "osbc_call_attempts_total" || f.name == "osbc_signalling_events_total" {
			found++
			if !f.readAt.Equal(st.Time) {
				t.Errorf("%s was read at %v, not %v", f.name, f.readAt, st.Time)
			}
		}
	}
	if found != 2 {
		t.Errorf("%d families", found)
	}
}
