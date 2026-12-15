// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/i3log/service"
	"github.com/tftsr-llc/tftsr-osbc/internal/i3log/spool"
)

func i3Harness(t *testing.T, st service.Status, configured bool, err error) *harness {
	t.Helper()
	return newHarnessWith(t, func(d *Deps) {
		d.I3 = func() (service.Status, bool, error) { return st, configured, err }
	})
}

func TestTheI3LoggingMetricsAreExposed(t *testing.T) {
	st := service.Status{Received: 20, Submitted: 15, NotMarked: 1, Malformed: 2, Rejected: 1, Dropped: 1, Lost: 3, SpoolBytes: 4096, SpoolBudget: 1 << 20,
		Servers: []spool.ServerHealth{{Name: "primary", Up: true, QueueDepth: 4, QueueBytes: 2048, OldestAge: 90 * time.Second, Delivered: 11, Retries: 2,
			Quarantined: 1, QuarantineEvicted: 2, QuarantineLost: 3}, {Name: "backup"}}}
	h := i3Harness(t, st, true, nil)
	text := string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body)
	m := parseProm(t, text)
	for k, v := range map[string]string{
		"osbc_i3log_up": "1", "osbc_i3log_copies_received_total": "20", "osbc_i3log_events_submitted_total": "15",
		`osbc_i3log_copies_discarded_total{reason="not_marked"}`: "1", `osbc_i3log_copies_discarded_total{reason="malformed"}`: "2",
		`osbc_i3log_copies_discarded_total{reason="rejected"}`: "1", `osbc_i3log_copies_discarded_total{reason="dropped"}`: "1",
		"osbc_i3log_events_lost_total": "3", "osbc_i3log_spool_bytes": "4096", "osbc_i3log_spool_budget_bytes": "1048576",
		`osbc_i3log_server_up{server="primary"}`: "1", `osbc_i3log_server_up{server="backup"}`: "0",
		`osbc_i3log_server_queue_events{server="primary"}`: "4", `osbc_i3log_server_queue_bytes{server="primary"}`: "2048",
		`osbc_i3log_server_oldest_event_seconds{server="primary"}`: "90", `osbc_i3log_server_delivered_total{server="primary"}`: "11",
		`osbc_i3log_server_retries_total{server="primary"}`: "2", `osbc_i3log_server_refused_total{server="primary"}`: "4",
	} {
		if got := m[k]; got != v {
			t.Errorf("%s: %q, want %s", k, got, v)
		}
	}
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "MONITORING.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(text, "\n") {
		if name, ok := strings.CutPrefix(line, "# TYPE osbc_i3log_"); ok {
			name, typ, _ := strings.Cut(name, " ")
			if !strings.Contains(string(doc), "| `osbc_i3log_"+name+"` | "+typ+" |") {
				t.Errorf("the manual has no row for osbc_i3log_%s (%s)", name, typ)
			}
		}
	}
}

// Without the section there is nothing to say; with a status that cannot be read, only that it is not up: no number is made up.
func TestTheI3LoggingMetricsSayOnlyWhatIsKnown(t *testing.T) {
	h := i3Harness(t, service.Status{}, false, nil)
	if text := string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body); strings.Contains(text, "osbc_i3log") {
		t.Errorf("not configured: %s", text)
	}
	h = i3Harness(t, service.Status{Received: 5}, true, errors.New("stale"))
	m := parseProm(t, string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body))
	if m["osbc_i3log_up"] != "0" {
		t.Errorf("up %q", m["osbc_i3log_up"])
	}
	for k := range m {
		if strings.HasPrefix(k, "osbc_i3log_") && k != "osbc_i3log_up" {
			t.Errorf("%s from a status that could not be read", k)
		}
	}
}

// The status is written by another service: no more servers than can be configured, each once, and only names a configuration could give.
func TestTheI3LoggingStatusCannotMakeSeriesWithoutBound(t *testing.T) {
	st := service.Status{}
	for _, n := range []string{"a", "a", "", "b c", strings.Repeat("x", 65), "b", "c", "d", "e", "f"} {
		st.Servers = append(st.Servers, spool.ServerHealth{Name: n, Up: true})
	}
	h := i3Harness(t, st, true, nil)
	m := parseProm(t, string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body))
	var got []string
	for k := range m {
		if name, ok := strings.CutPrefix(k, `osbc_i3log_server_up{server="`); ok {
			got = append(got, strings.TrimSuffix(name, `"}`))
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"a", "b", "c", "d"}) {
		t.Errorf("%v", got)
	}
}
