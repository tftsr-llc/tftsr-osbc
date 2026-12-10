// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const goodMetrics = `# TYPE osbc_lost_requests_total counter
osbc_lost_requests_total{outcome="routed"} 10
osbc_lost_requests_total{outcome="timeout"} 3
osbc_lost_requests_total{outcome="unmapped-uri"} 1
# TYPE osbc_lost_request_duration_seconds histogram
osbc_lost_request_duration_seconds_bucket{le="0.005"} 2
osbc_lost_request_duration_seconds_bucket{le="0.1"} 9
osbc_lost_request_duration_seconds_bucket{le="2"} 14
osbc_lost_request_duration_seconds_bucket{le="+Inf"} 14
osbc_lost_request_duration_seconds_sum 1.5
osbc_lost_request_duration_seconds_count 14
# TYPE osbc_lost_log_lines_suppressed_total counter
osbc_lost_log_lines_suppressed_total 0
# TYPE osbc_lost_servers_unavailable gauge
osbc_lost_servers_unavailable 1
# TYPE osbc_lost_servers gauge
osbc_lost_servers 2
`

func TestTheSidecarsMetricsAreParsed(t *testing.T) {
	m, err := ParseLostMetrics([]byte(goodMetrics))
	if err != nil {
		t.Fatal(err)
	}
	if m.Servers != 2 || m.Unavailable != 1 || !m.MetricsOK {
		t.Errorf("%+v", m)
	}
	if m.Outcomes["routed"] != 10 || m.Outcomes["timeout"] != 3 || m.Outcomes["unmapped-uri"] != 1 {
		t.Errorf("%v", m.Outcomes)
	}
	l := m.Latency
	if l == nil || l.Count != 14 || l.Sum != 1.5 || len(l.Buckets) != 3 || l.Buckets[1].Le != 0.1 || l.Buckets[1].Count != 9 {
		t.Errorf("%+v", l)
	}
}

func TestAnOutcomeThatIsNotInTheClosedListIsFoldedIntoOther(t *testing.T) {
	in := "osbc_lost_requests_total{outcome=\"urn:service:sos.police\"} 5\nosbc_lost_requests_total{outcome=\"123 Main St\"} 2\nosbc_lost_requests_total{outcome=\"routed\"} 1\n"
	m, err := ParseLostMetrics([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if m.Outcomes["other"] != 7 || m.Outcomes["routed"] != 1 || len(m.Outcomes) != 2 {
		t.Errorf("%v", m.Outcomes)
	}
	for k := range m.Outcomes {
		if strings.ContainsAny(k, ": ") {
			t.Errorf("a label value got through: %q", k)
		}
	}
}

func TestHostileMetricsAreRefused(t *testing.T) {
	many := strings.Repeat("osbc_lost_requests_total{outcome=\"routed\"} 1\n", 3000)
	manyBuckets := ""
	for i := 0; i < 100; i++ {
		manyBuckets += fmt.Sprintf("osbc_lost_request_duration_seconds_bucket{le=\"%d\"} 1\n", i+1)
	}
	for name, in := range map[string]string{
		"an extra label":                           `osbc_lost_requests_total{outcome="timeout",uri="sip:x"} 1` + "\n",
		"another label name":                       `osbc_lost_requests_total{uri="timeout"} 1` + "\n",
		"a negative counter":                       `osbc_lost_requests_total{outcome="timeout"} -1` + "\n",
		"a counter that is no number":              `osbc_lost_requests_total{outcome="timeout"} many` + "\n",
		"a fractional counter":                     `osbc_lost_requests_total{outcome="timeout"} 1.5` + "\n",
		"an unclosed label":                        `osbc_lost_requests_total{outcome="timeout" 1` + "\n",
		"an escape in a label":                     `osbc_lost_requests_total{outcome="a\"b"} 1` + "\n",
		"a timestamp":                              `osbc_lost_requests_total{outcome="timeout"} 1 1700000000` + "\n",
		"a NaN sum":                                "osbc_lost_request_duration_seconds_sum NaN\n",
		"an infinite sum":                          "osbc_lost_request_duration_seconds_sum +Inf\n",
		"a negative sum":                           "osbc_lost_request_duration_seconds_sum -1\n",
		"a huge gauge":                             "osbc_lost_servers 99999999999\n",
		"too many lines":                           many,
		"too many buckets":                         manyBuckets + "osbc_lost_request_duration_seconds_bucket{le=\"+Inf\"} 1\nosbc_lost_request_duration_seconds_sum 1\nosbc_lost_request_duration_seconds_count 1\n",
		"a bucket that falls":                      "osbc_lost_request_duration_seconds_bucket{le=\"1\"} 5\nosbc_lost_request_duration_seconds_bucket{le=\"2\"} 3\nosbc_lost_request_duration_seconds_bucket{le=\"+Inf\"} 5\nosbc_lost_request_duration_seconds_sum 1\nosbc_lost_request_duration_seconds_count 5\n",
		"a repeated bound":                         "osbc_lost_request_duration_seconds_bucket{le=\"1\"} 1\nosbc_lost_request_duration_seconds_bucket{le=\"1\"} 1\nosbc_lost_request_duration_seconds_bucket{le=\"+Inf\"} 1\nosbc_lost_request_duration_seconds_sum 1\nosbc_lost_request_duration_seconds_count 1\n",
		"no infinite bucket":                       "osbc_lost_request_duration_seconds_bucket{le=\"1\"} 1\nosbc_lost_request_duration_seconds_sum 1\nosbc_lost_request_duration_seconds_count 1\n",
		"an infinite bucket that is not the count": "osbc_lost_request_duration_seconds_bucket{le=\"+Inf\"} 2\nosbc_lost_request_duration_seconds_sum 1\nosbc_lost_request_duration_seconds_count 1\n",
		"a bound that is no number":                "osbc_lost_request_duration_seconds_bucket{le=\"soon\"} 1\n",
		"a NUL":                                    "osbc_lost_servers 1\x00\n",
	} {
		if m, err := ParseLostMetrics([]byte(in)); err == nil {
			t.Errorf("%s was accepted: %+v", name, m)
		}
	}
}

func TestMetricsOfOtherNamesAreIgnored(t *testing.T) {
	m, err := ParseLostMetrics([]byte("go_goroutines 12\nosbc_lost_log_lines_suppressed_total 4\nsomething{uri=\"sip:x\"} 1\n"))
	if err != nil || m.Servers != 0 || len(m.Outcomes) != 0 || m.Latency != nil {
		t.Errorf("%+v %v", m, err)
	}
}

// lostSidecar serves what the sidecar's status port serves.
func lostSidecar(t *testing.T, healthz func(http.ResponseWriter), metrics func(http.ResponseWriter)) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { healthz(w) })
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) { metrics(w) })
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func pointLost(t *testing.T, url string, configured bool) {
	t.Helper()
	old, oldURL := LostConfig, LostStatusURL
	t.Cleanup(func() { LostConfig, LostStatusURL = old, oldURL })
	LostConfig, LostStatusURL = filepath.Join(t.TempDir(), "osbc.json"), url
	if configured {
		if err := os.WriteFile(LostConfig, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func okHealth(w http.ResponseWriter)  { _, _ = w.Write([]byte("ok\n")) }
func okMetrics(w http.ResponseWriter) { _, _ = w.Write([]byte(goodMetrics)) }

func TestAHostWithoutLoSTHasNoLostBlock(t *testing.T) {
	var hits atomic.Int32
	s := lostSidecar(t, func(w http.ResponseWriter) { hits.Add(1); okHealth(w) }, okMetrics)
	pointLost(t, s.URL, false)
	if l := collectLost(); l != nil {
		t.Errorf("%+v", l)
	}
	if hits.Load() != 0 {
		t.Error("the sidecar was asked on a host that has none")
	}
	if st := Collect(func(string, ...string) ([]byte, error) { return nil, fmt.Errorf("no") }, time.Now()); st.Lost != nil {
		t.Errorf("%+v", st.Lost)
	}
}

func TestTheSidecarsStateIsCollected(t *testing.T) {
	s := lostSidecar(t, okHealth, okMetrics)
	pointLost(t, s.URL, true)
	l := collectLost()
	if l == nil || !l.Configured || !l.Up || !l.MetricsOK || l.Servers != 2 || l.Unavailable != 1 || l.Outcomes["timeout"] != 3 || l.Latency == nil {
		t.Fatalf("%+v", l)
	}
	// it is in the status that is published, and nothing of a call is
	st := Status{Version: 1, Time: time.Now(), Lost: l}
	p := filepath.Join(t.TempDir(), "status.json")
	if err := Publish(p, st); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p) //nolint:gosec // a file of the test's own temporary folder
	if !strings.Contains(string(b), `"lost":{"configured":true,"up":true`) {
		t.Errorf("%s", b)
	}
	got, err := Read(p, time.Now())
	if err != nil || got.Lost == nil || got.Lost.Servers != 2 || got.Lost.Latency == nil || got.Lost.Latency.Buckets[0].Le != 0.005 {
		t.Errorf("%+v %v", got.Lost, err)
	}
}

func TestASidecarThatDoesNotAnswerIsNotUp(t *testing.T) {
	s := lostSidecar(t, okHealth, okMetrics)
	url := s.URL
	s.Close()
	pointLost(t, url, true)
	l := collectLost()
	if l == nil || !l.Configured || l.Up || l.MetricsOK || l.Outcomes != nil {
		t.Errorf("%+v", l)
	}
}

func TestOnlyA200OkIsUp(t *testing.T) {
	for name, h := range map[string]func(http.ResponseWriter){
		"500":          func(w http.ResponseWriter) { w.WriteHeader(500) },
		"another body": func(w http.ResponseWriter) { _, _ = w.Write([]byte("fine")) },
		"empty":        func(http.ResponseWriter) {},
		"a long body":  func(w http.ResponseWriter) { _, _ = w.Write([]byte(strings.Repeat("ok", 1000))) },
	} {
		s := lostSidecar(t, h, okMetrics)
		pointLost(t, s.URL, true)
		if l := collectLost(); l == nil || l.Up {
			t.Errorf("%s: %+v", name, l)
		}
	}
}

func TestMetricsThatCannotBeUsedLeaveTheSidecarUpAndTheMetricsUnknown(t *testing.T) {
	for name, h := range map[string]func(http.ResponseWriter){
		"500":     func(w http.ResponseWriter) { w.WriteHeader(500) },
		"hostile": func(w http.ResponseWriter) { _, _ = w.Write([]byte("osbc_lost_servers -4\n")) },
		"too large": func(w http.ResponseWriter) {
			_, _ = w.Write([]byte(strings.Repeat("# padding padding padding\n", 1<<16)))
		},
	} {
		s := lostSidecar(t, okHealth, h)
		pointLost(t, s.URL, true)
		if l := collectLost(); l == nil || !l.Up || l.MetricsOK || l.Servers != 0 || l.Outcomes != nil {
			t.Errorf("%s: %+v", name, l)
		}
	}
}

func TestARedirectIsNotFollowed(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { elsewhere.Add(1); okHealth(w) }))
	defer other.Close()
	s := lostSidecar(t, func(w http.ResponseWriter) { w.Header().Set("Location", other.URL); w.WriteHeader(http.StatusFound) }, okMetrics)
	pointLost(t, s.URL, true)
	if l := collectLost(); l == nil || l.Up {
		t.Errorf("%+v", l)
	}
	if elsewhere.Load() != 0 {
		t.Error("the redirect was followed")
	}
}

func TestASlowSidecarIsGivenTwoSecondsInAll(t *testing.T) {
	if LostTimeout != 2*time.Second {
		t.Fatalf("the limit is %s", LostTimeout)
	}
	old := LostTimeout
	t.Cleanup(func() { LostTimeout = old })
	LostTimeout = 300 * time.Millisecond
	release := make(chan struct{})
	s := lostSidecar(t, func(w http.ResponseWriter) { <-release; okHealth(w) }, okMetrics)
	defer close(release)
	pointLost(t, s.URL, true)
	start := time.Now()
	l := collectLost()
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("took %s", took)
	}
	if l == nil || l.Up {
		t.Errorf("%+v", l)
	}
}

func TestOnlyALoopbackAddressIsAsked(t *testing.T) {
	for _, u := range []string{"http://192.0.2.1:8096", "http://example.org:8096", "http://localhost:8096", "https://127.0.0.1:8096", "http://127.0.0.1.example.org:8096", "http://[2001:db8::1]:8096", "file:///etc/passwd", "http://user@127.0.0.1:8096"} {
		if err := checkLostURL(u); err == nil {
			t.Errorf("%s was allowed", u)
		}
	}
	for _, u := range []string{"http://127.0.0.1:8096", "http://127.0.0.1:1", "http://[::1]:8096"} {
		if err := checkLostURL(u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	pointLost(t, "http://192.0.2.1:8096", true)
	start := time.Now()
	if l := collectLost(); l == nil || l.Up || time.Since(start) > time.Second {
		t.Errorf("%+v", l)
	}
}

func TestAProxyInTheEnvironmentIsNotUsed(t *testing.T) {
	var proxied atomic.Int32
	px := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { proxied.Add(1) }))
	defer px.Close()
	t.Setenv("HTTP_PROXY", px.URL)
	t.Setenv("http_proxy", px.URL)
	s := lostSidecar(t, okHealth, okMetrics)
	pointLost(t, s.URL, true)
	if l := collectLost(); l == nil || !l.Up {
		t.Errorf("%+v", l)
	}
	if proxied.Load() != 0 {
		t.Error("the proxy was used")
	}
}
