// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

func captureHarness(t *testing.T, counters map[string]int64) *harness {
	t.Helper()
	h, _, st := metricsHarness(t)
	for k, v := range counters {
		st.Counters[k] = v
	}
	return h
}

func TestTheCaptureCountersAreMetricsByFeedAndAreNotSignallingEvents(t *testing.T) {
	h := captureHarness(t, map[string]int64{
		"cap_homer-1_sent": 100, "cap_homer-1_drop_queue": 1, "cap_homer-1_drop_rate": 2, "cap_homer-1_drop_size": 3, "cap_homer-1_drop_down": 4,
		"cap_homer-1_errors": 5, "cap_homer-1_down": 6, "cap_b_sent": 7,
		"cap_b_bogus": 9, "cap_my_feed_sent": 9, "cap_a_b_errors": 9, "cap_x_drop_other": 9, "cap_": 9, "cap_sent": 9, // not a feed and a kind of the closed list
	})
	text := string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body)
	m := parseProm(t, text)
	want := map[string]string{
		`osbc_capture_sent_total{feed="homer-1"}`: "100", `osbc_capture_sent_total{feed="b"}`: "7",
		`osbc_capture_dropped_total{feed="homer-1",reason="queue"}`: "1", `osbc_capture_dropped_total{feed="homer-1",reason="rate"}`: "2",
		`osbc_capture_dropped_total{feed="homer-1",reason="size"}`: "3", `osbc_capture_dropped_total{feed="homer-1",reason="down"}`: "4",
		`osbc_capture_errors_total{feed="homer-1"}`: "5", `osbc_capture_feed_down_events_total{feed="homer-1"}`: "6",
	}
	for k, v := range want {
		if got, ok := m[k]; !ok || got != v {
			t.Errorf("%s: %q (%v), want %s", k, got, ok, v)
		}
	}
	for k := range m {
		if strings.HasPrefix(k, "osbc_signalling_events_total") && strings.Contains(k, `kind="cap_`) {
			t.Errorf("a capture counter is a signalling event: %s", k)
		}
		if strings.Contains(k, "my_feed") || strings.Contains(k, "a_b") || strings.Contains(k, `feed="my`) {
			t.Errorf("a name with an underscore in its feed got out: %s", k)
		}
		if strings.Contains(k, "bogus") || strings.Contains(k, "other") {
			t.Errorf("an unknown kind got out: %s", k)
		}
	}
	if m[`osbc_signalling_events_total{kind="cac_refused"}`] != "4" {
		t.Error("the other counters are gone")
	}
	for _, f := range []string{"osbc_capture_sent_total", "osbc_capture_dropped_total", "osbc_capture_errors_total", "osbc_capture_feed_down_events_total"} {
		if !strings.Contains(text, "# HELP "+f+" ") || !strings.Contains(text, "# TYPE "+f+" counter\n") {
			t.Errorf("%s has no HELP or TYPE", f)
		}
	}
	// deterministic order: feed b before homer-1, reasons in the order queue, rate, size, down
	if strings.Index(text, `osbc_capture_sent_total{feed="b"}`) > strings.Index(text, `osbc_capture_sent_total{feed="homer-1"}`) {
		t.Error("not sorted by feed")
	}
	if a, b := strings.Index(text, `reason="queue"`), strings.Index(text, `reason="down"`); a < 0 || a > b {
		t.Error("reasons not in a fixed order")
	}
}

func TestNoCaptureMetricsWithoutCaptureCounters(t *testing.T) {
	h, _, _ := metricsHarness(t)
	if text := string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body); strings.Contains(text, "osbc_capture_") {
		t.Errorf("capture metrics on a host with no feed")
	}
}

func capUp(c map[string]int64) sigstatus.Status {
	st := up()
	for k, v := range c {
		st.Counters[k] = v
	}
	return st
}

func TestTheCaptureAlarmsAreInTheCatalogueWithTheirSeverity(t *testing.T) {
	for id, sev := range map[string]alarm.Severity{"capture.feed_unreachable": alarm.Major, "capture.feed_dropping": alarm.Minor} {
		d, ok := alarm.Lookup(id)
		if !ok || d.Severity != sev {
			t.Errorf("%s: %+v %v", id, d, ok)
		}
		if !hasID(signallingIDs, id) {
			t.Errorf("%s is not among the alarms of the published status", id)
		}
		var tr sigTracker
		if _, m := tr.conditions(t0, up(), nil, nil); !hasID(m, id) {
			t.Errorf("%s is not managed while the status is current", id)
		}
	}
}

func TestAFeedThatWentDownRaisesUnreachableForFiveMinutesAndNamesTheFeed(t *testing.T) {
	var tr sigTracker
	tr.conditions(t0, capUp(map[string]int64{"cap_a_down": 0, "cap_b_down": 0}), nil, nil)
	if c, _ := tr.conditions(t0.Add(30*time.Second), capUp(map[string]int64{"cap_a_down": 0, "cap_b_down": 0}), nil, nil); ids(c) != "" {
		t.Fatalf("no rise: %s", ids(c))
	}
	c, _ := tr.conditions(t0.Add(time.Minute), capUp(map[string]int64{"cap_a_down": 1, "cap_b_down": 0}), nil, nil)
	first, ok := condOf(c, "capture.feed_unreachable")
	if !ok || ids(c) != "capture.feed_unreachable" || !strings.Contains(first.Detail, "a") || strings.Contains(first.Detail, "cap_") {
		t.Fatalf("%s %q", ids(c), first.Detail)
	}
	// more of the same: the detail does not move; held to five minutes after the last rise (12:01)
	c, _ = tr.conditions(t0.Add(2*time.Minute), capUp(map[string]int64{"cap_a_down": 9, "cap_b_down": 0}), nil, nil)
	if got, _ := condOf(c, "capture.feed_unreachable"); got.Detail != first.Detail {
		t.Errorf("moved: %q %q", first.Detail, got.Detail)
	}
	same := capUp(map[string]int64{"cap_a_down": 9, "cap_b_down": 0})
	if c, _ := tr.conditions(t0.Add(2*time.Minute+5*time.Minute-time.Second), same, nil, nil); ids(c) != "capture.feed_unreachable" {
		t.Errorf("ended early: %s", ids(c))
	}
	if c, _ := tr.conditions(t0.Add(7*time.Minute), same, nil, nil); ids(c) != "" {
		t.Errorf("not ended: %s", ids(c))
	}
}

func TestACaptureFeedThatAppearsLaterCountsFromZero(t *testing.T) {
	var tr sigTracker
	tr.conditions(t0, up(), nil, nil)
	c, _ := tr.conditions(t0.Add(30*time.Second), capUp(map[string]int64{"cap_new_down": 1}), nil, nil)
	if ids(c) != "capture.feed_unreachable" {
		t.Errorf("%s", ids(c))
	}
}

func TestDroppingIsRaisedByQueueRateSizeAndErrorsButNotByDropDownOrSent(t *testing.T) {
	for _, k := range []string{"drop_queue", "drop_rate", "drop_size", "errors"} {
		var tr sigTracker
		tr.conditions(t0, capUp(map[string]int64{"cap_f_" + k: 0}), nil, nil)
		c, _ := tr.conditions(t0.Add(30*time.Second), capUp(map[string]int64{"cap_f_" + k: 3}), nil, nil)
		got, ok := condOf(c, "capture.feed_dropping")
		if !ok || ids(c) != "capture.feed_dropping" || !strings.Contains(got.Detail, "f") {
			t.Errorf("%s: %s %q", k, ids(c), got.Detail)
		}
	}
	for _, k := range []string{"drop_down", "sent"} {
		var tr sigTracker
		tr.conditions(t0, capUp(map[string]int64{"cap_f_" + k: 0}), nil, nil)
		if c, _ := tr.conditions(t0.Add(30*time.Second), capUp(map[string]int64{"cap_f_" + k: 50}), nil, nil); ids(c) != "" {
			t.Errorf("%s raised %s", k, ids(c))
		}
	}
}

func TestDroppingIsHeldTenMinutesAndNamesEveryFeedSteadily(t *testing.T) {
	var tr sigTracker
	tr.conditions(t0, capUp(map[string]int64{"cap_a_errors": 0, "cap_b_drop_rate": 0}), nil, nil)
	c, _ := tr.conditions(t0.Add(30*time.Second), capUp(map[string]int64{"cap_a_errors": 1, "cap_b_drop_rate": 1}), nil, nil)
	first, _ := condOf(c, "capture.feed_dropping")
	if !strings.Contains(first.Detail, "a, b") || !strings.Contains(first.Detail, "since 12:00:30Z") {
		t.Fatalf("%q", first.Detail)
	}
	c, _ = tr.conditions(t0.Add(2*time.Minute), capUp(map[string]int64{"cap_a_errors": 50, "cap_b_drop_rate": 1}), nil, nil)
	if got, _ := condOf(c, "capture.feed_dropping"); got.Detail != first.Detail {
		t.Errorf("moved: %q", got.Detail)
	}
	same := capUp(map[string]int64{"cap_a_errors": 50, "cap_b_drop_rate": 1})
	if c, _ := tr.conditions(t0.Add(2*time.Minute+10*time.Minute-time.Second), same, nil, nil); ids(c) != "capture.feed_dropping" {
		t.Errorf("ended early: %s", ids(c))
	}
	if c, _ := tr.conditions(t0.Add(13*time.Minute), same, nil, nil); ids(c) != "" {
		t.Errorf("not ended: %s", ids(c))
	}
}

func TestACaptureRestartOfTheServiceCountsAsARise(t *testing.T) {
	var tr sigTracker
	tr.conditions(t0, capUp(map[string]int64{"cap_a_errors": 40}), nil, nil)
	c, _ := tr.conditions(t0.Add(30*time.Second), capUp(map[string]int64{"cap_a_errors": 2}), nil, nil)
	if ids(c) != "capture.feed_dropping" {
		t.Errorf("%s", ids(c))
	}
}

func TestTheCaptureAlarmsAreKeptAfterARestartOfTheService(t *testing.T) {
	var tr sigTracker
	tr.seed(t0, []alarm.Alarm{{ID: "capture.feed_unreachable", Detail: "unreachable feeds: a, b since 11:58:00Z"}, {ID: "capture.feed_dropping", Detail: "dropping feeds: c since 11:58:00Z"}})
	c, _ := tr.conditions(t0.Add(time.Minute), up(), nil, nil)
	u, _ := condOf(c, "capture.feed_unreachable")
	d, _ := condOf(c, "capture.feed_dropping")
	if !strings.Contains(u.Detail, "a, b") || !strings.Contains(d.Detail, "c") {
		t.Errorf("%+v %+v", u, d)
	}
}
