// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

var wantLostIDs = []string{"lost.unreachable", "lost.default_routing", "lost.unmapped_uri"}

var t0 = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// lostUp is a healthy status with the sidecar, two servers, both available, and the counters at the given values.
func lostUp(outcomes map[string]int64, kam map[string]int64) sigstatus.Status {
	st := up()
	st.Counters = map[string]int64{}
	for k, v := range kam {
		st.Counters[k] = v
	}
	o := map[string]int64{}
	for k, v := range outcomes {
		o[k] = v
	}
	st.Lost = &sigstatus.LostInfo{Configured: true, Up: true, MetricsOK: true, Servers: 2, Outcomes: o}
	return st
}

func hasID(ids []string, id string) bool {
	for _, i := range ids {
		if i == id {
			return true
		}
	}
	return false
}

func condOf(cs []alarm.Condition, id string) (alarm.Condition, bool) {
	for _, c := range cs {
		if c.ID == id {
			return c, true
		}
	}
	return alarm.Condition{}, false
}

func TestTheLostAlarmsAreInTheCatalogueAndAreManagedAsTheOthersAre(t *testing.T) {
	for _, id := range wantLostIDs {
		d, ok := alarm.Lookup(id)
		if !ok || d.Severity != alarm.Major {
			t.Errorf("%s: %+v %v", id, d, ok)
		}
		if !hasID(signallingIDs, id) {
			t.Errorf("%s is not among the alarms of the published status", id)
		}
	}
}

func TestLostUnreachableNeedsThreeBadPollsToRaiseAndThreeGoodToClear(t *testing.T) {
	good := func() sigstatus.Status { return lostUp(nil, nil) }
	down := func() sigstatus.Status { s := good(); s.Lost.Up, s.Lost.MetricsOK = false, false; return s }
	allOut := func() sigstatus.Status { s := good(); s.Lost.Unavailable = 2; return s }
	someOut := func() sigstatus.Status { s := good(); s.Lost.Unavailable = 1; return s }
	type step struct {
		st     sigstatus.Status
		raised bool
		detail string
	}
	for name, steps := range map[string][]step{
		"three bad polls raise":                                 {{down(), false, ""}, {down(), false, ""}, {down(), true, "the LoST sidecar does not answer"}, {down(), true, "the LoST sidecar does not answer"}},
		"two bad polls and a good one raise nothing":            {{down(), false, ""}, {down(), false, ""}, {good(), false, ""}, {down(), false, ""}, {down(), false, ""}, {good(), false, ""}},
		"three good polls clear":                                {{down(), false, ""}, {down(), false, ""}, {down(), true, ""}, {good(), true, ""}, {good(), true, ""}, {good(), false, ""}},
		"a bad poll in between restarts the count of good ones": {{down(), false, ""}, {down(), false, ""}, {down(), true, ""}, {good(), true, ""}, {good(), true, ""}, {down(), true, ""}, {good(), true, ""}, {good(), true, ""}, {good(), false, ""}},
		"every server unavailable":                              {{allOut(), false, ""}, {allOut(), false, ""}, {allOut(), true, "every LoST server is unavailable"}},
		"one of two servers unavailable is not it":              {{someOut(), false, ""}, {someOut(), false, ""}, {someOut(), false, ""}, {someOut(), false, ""}},
	} {
		var tr sigTracker
		for i, s := range steps {
			c, m := tr.conditions(t0.Add(time.Duration(i)*30*time.Second), s.st, nil, nil)
			got, ok := condOf(c, "lost.unreachable")
			if ok != s.raised {
				t.Errorf("%s, poll %d: raised %v, want %v", name, i+1, ok, s.raised)
			}
			if s.detail != "" && got.Detail != s.detail {
				t.Errorf("%s, poll %d: detail %q", name, i+1, got.Detail)
			}
			if !hasID(m, "lost.unreachable") {
				t.Errorf("%s: not managed", name)
			}
		}
	}
}

func TestLostUnreachableIsNotRaisedByWhatIsNotKnown(t *testing.T) {
	var tr sigTracker
	for i := 0; i < 6; i++ {
		s := lostUp(nil, nil)
		s.Lost.MetricsOK, s.Lost.Servers, s.Lost.Unavailable = false, 0, 0 // up, with no counters: nothing is known of the servers
		if c, _ := tr.conditions(t0.Add(time.Duration(i)*30*time.Second), s, nil, nil); ids(c) != "" {
			t.Fatalf("poll %d: %s", i, ids(c))
		}
	}
	for i := 0; i < 6; i++ {
		s := lostUp(nil, nil)
		s.Lost.Servers, s.Lost.Unavailable = 0, 0 // an older sidecar that does not say how many servers it has
		if c, _ := tr.conditions(t0.Add(time.Hour+time.Duration(i)*30*time.Second), s, nil, nil); ids(c) != "" {
			t.Fatalf("poll %d: %s", i, ids(c))
		}
	}
}

func TestADefaultRoutingAlarmNeedsARiseOfAReasonThatMeansTheSidecarCouldNotAnswer(t *testing.T) {
	for _, o := range []string{"timeout", "unreachable", "server-error", "redirect", "bad-response", "rejected", "overload"} {
		var tr sigTracker
		tr.conditions(t0, lostUp(map[string]int64{o: 5}, nil), nil, nil) // the baseline
		if c, _ := tr.conditions(t0.Add(30*time.Second), lostUp(map[string]int64{o: 5}, nil), nil, nil); ids(c) != "" {
			t.Errorf("%s: no rise, yet %s", o, ids(c))
		}
		c, _ := tr.conditions(t0.Add(time.Minute), lostUp(map[string]int64{o: 6}, nil), nil, nil)
		got, ok := condOf(c, "lost.default_routing")
		if !ok || !strings.Contains(got.Detail, o) || ids(c) != "lost.default_routing" {
			t.Errorf("%s: %s %q", o, ids(c), got.Detail)
		}
	}
	for _, k := range []string{"lost_default_noanswer", "lost_default_noworker"} {
		var tr sigTracker
		tr.conditions(t0, lostUp(nil, map[string]int64{k: 1}), nil, nil)
		c, _ := tr.conditions(t0.Add(30*time.Second), lostUp(nil, map[string]int64{k: 2}), nil, nil)
		got, ok := condOf(c, "lost.default_routing")
		if !ok || !strings.Contains(got.Detail, k) {
			t.Errorf("%s: %s %q", k, ids(c), got.Detail)
		}
	}
}

func TestOutcomesThatAreTheCallersOrPolicyAreMetricsOnly(t *testing.T) {
	for _, o := range []string{"routed", "no-location", "bad-location", "by-reference", "routing-not-allowed", "bad-service", "bad-request", "too-large", "internal", "other"} {
		var tr sigTracker
		tr.conditions(t0, lostUp(map[string]int64{o: 0}, nil), nil, nil)
		if c, _ := tr.conditions(t0.Add(30*time.Second), lostUp(map[string]int64{o: 50}, nil), nil, nil); ids(c) != "" {
			t.Errorf("%s raised %s", o, ids(c))
		}
	}
	for _, k := range []string{"lost_overflow_cac", "lost_overflow_setup", "lost_overflow_unavailable"} { // the overflow counters are metrics, with their own meaning
		var tr sigTracker
		tr.conditions(t0, lostUp(nil, map[string]int64{k: 0}), nil, nil)
		if c, _ := tr.conditions(t0.Add(30*time.Second), lostUp(nil, map[string]int64{k: 9}), nil, nil); ids(c) != "" {
			t.Errorf("%s raised %s", k, ids(c))
		}
	}
}

func TestDefaultRoutingIsOneAggregatedAlarmHeldTenMinutesWithASteadyDetail(t *testing.T) {
	var tr sigTracker
	tr.conditions(t0, lostUp(nil, nil), nil, nil)
	// three reasons at once and many calls: one alarm
	c, _ := tr.conditions(t0.Add(30*time.Second), lostUp(map[string]int64{"timeout": 400, "unreachable": 20, "overload": 7}, map[string]int64{"lost_default_noanswer": 3}), nil, nil)
	n := 0
	for _, x := range c {
		if x.ID == "lost.default_routing" {
			n++
		}
	}
	first, _ := condOf(c, "lost.default_routing")
	if n != 1 || first.Key != "" || !strings.Contains(first.Detail, "since 12:00:30Z") {
		t.Fatalf("%d %+v", n, first)
	}
	for _, want := range []string{"timeout", "unreachable", "overload", "lost_default_noanswer"} {
		if !strings.Contains(first.Detail, want) {
			t.Errorf("the detail does not name %s: %q", want, first.Detail)
		}
	}
	if strings.ContainsAny(first.Detail, "0123456789") && strings.Contains(first.Detail, "400") {
		t.Errorf("the detail carries a count that changes: %q", first.Detail)
	}
	// the run goes on with more of the same: the detail does not change
	c, _ = tr.conditions(t0.Add(2*time.Minute), lostUp(map[string]int64{"timeout": 900, "unreachable": 20, "overload": 7}, map[string]int64{"lost_default_noanswer": 3}), nil, nil)
	if got, _ := condOf(c, "lost.default_routing"); got.Detail != first.Detail {
		t.Errorf("the detail moved: %q then %q", first.Detail, got.Detail)
	}
	// held until ten minutes after the last rise (at 12:02), not before
	same := lostUp(map[string]int64{"timeout": 900, "unreachable": 20, "overload": 7}, map[string]int64{"lost_default_noanswer": 3})
	if c, _ := tr.conditions(t0.Add(2*time.Minute+10*time.Minute-time.Second), same, nil, nil); ids(c) != "lost.default_routing" {
		t.Errorf("ended early: %s", ids(c))
	}
	if c, _ := tr.conditions(t0.Add(12*time.Minute), same, nil, nil); ids(c) != "" {
		t.Errorf("not ended: %s", ids(c))
	}
	// a rise after the end is a new run, with its own start
	c, _ = tr.conditions(t0.Add(13*time.Minute), lostUp(map[string]int64{"timeout": 901, "unreachable": 20, "overload": 7}, map[string]int64{"lost_default_noanswer": 3}), nil, nil)
	if got, _ := condOf(c, "lost.default_routing"); !strings.Contains(got.Detail, "since 12:13:00Z") || strings.Contains(got.Detail, "unreachable") {
		t.Errorf("%q", got.Detail)
	}
}

func TestACounterThatFallsIsARestartAndCountsInFull(t *testing.T) {
	var tr sigTracker
	tr.conditions(t0, lostUp(map[string]int64{"timeout": 1000}, map[string]int64{"lost_default_noworker": 50}), nil, nil)
	c, _ := tr.conditions(t0.Add(30*time.Second), lostUp(map[string]int64{"timeout": 4}, map[string]int64{"lost_default_noworker": 50}), nil, nil) // the sidecar restarted
	if got, _ := condOf(c, "lost.default_routing"); !strings.Contains(got.Detail, "timeout") {
		t.Errorf("a restart of the sidecar hid calls: %s", ids(c))
	}
	var tr2 sigTracker
	tr2.conditions(t0, lostUp(nil, map[string]int64{"lost_default_noworker": 50}), nil, nil)
	c, _ = tr2.conditions(t0.Add(30*time.Second), lostUp(nil, map[string]int64{"lost_default_noworker": 2}), nil, nil) // the signalling service restarted
	if got, _ := condOf(c, "lost.default_routing"); !strings.Contains(got.Detail, "lost_default_noworker") {
		t.Errorf("a restart of the signalling service hid calls: %s", ids(c))
	}
}

func TestMetricsThatWereNotReadAreNotACounterThatFell(t *testing.T) {
	var tr sigTracker
	tr.conditions(t0, lostUp(map[string]int64{"timeout": 100}, nil), nil, nil)
	blind := lostUp(nil, nil)
	blind.Lost.MetricsOK, blind.Lost.Outcomes = false, nil
	tr.conditions(t0.Add(30*time.Second), blind, nil, nil)
	if c, _ := tr.conditions(t0.Add(time.Minute), lostUp(map[string]int64{"timeout": 100}, nil), nil, nil); ids(c) != "" {
		t.Errorf("the counters came back and the whole count was taken for a rise: %s", ids(c))
	}
	// and counters of the signalling service that could not be read are not zeros either
	var tr2 sigTracker
	tr2.conditions(t0, lostUp(nil, map[string]int64{"lost_default_noanswer": 30}), nil, nil)
	b := lostUp(nil, nil)
	b.CountersOK, b.Counters = false, nil
	tr2.conditions(t0.Add(30*time.Second), b, nil, nil)
	if c, _ := tr2.conditions(t0.Add(time.Minute), lostUp(nil, map[string]int64{"lost_default_noanswer": 30}), nil, nil); ids(c) != "" {
		t.Errorf("%s", ids(c))
	}
}

func TestAnUnmappedURIIsItsOwnAlarmHeldThirtyMinutesAndNamesNoURI(t *testing.T) {
	var tr sigTracker
	tr.conditions(t0, lostUp(map[string]int64{"unmapped-uri": 2}, nil), nil, nil)
	c, _ := tr.conditions(t0.Add(30*time.Second), lostUp(map[string]int64{"unmapped-uri": 3}, nil), nil, nil)
	got, ok := condOf(c, "lost.unmapped_uri")
	if !ok || ids(c) != "lost.unmapped_uri" { // and not default routing
		t.Fatalf("%s", ids(c))
	}
	for _, bad := range []string{"sip:", "urn:", "@", "geo:"} {
		if strings.Contains(got.Detail, bad) {
			t.Errorf("%q", got.Detail)
		}
	}
	same := lostUp(map[string]int64{"unmapped-uri": 3}, nil)
	if c, _ := tr.conditions(t0.Add(30*time.Second+30*time.Minute-time.Second), same, nil, nil); ids(c) != "lost.unmapped_uri" {
		t.Errorf("ended early: %s", ids(c))
	}
	if c, _ := tr.conditions(t0.Add(31*time.Minute), same, nil, nil); ids(c) != "" {
		t.Errorf("not ended: %s", ids(c))
	}
}

func TestTheLostAlarmsAreManagedOnlyWhileThereIsALostBlockOrWasOne(t *testing.T) {
	var tr sigTracker
	// a host that never had LoST: its alarms are not managed
	if _, m := tr.conditions(t0, up(), nil, nil); hasID(m, "lost.unreachable") || hasID(m, "lost.default_routing") || hasID(m, "lost.unmapped_uri") {
		t.Errorf("%v", m)
	}
	// not configured is the same as no block
	s := up()
	s.Lost = &sigstatus.LostInfo{}
	if _, m := tr.conditions(t0, s, nil, nil); hasID(m, "lost.unreachable") {
		t.Errorf("%v", m)
	}
	// with LoST: managed
	tr.conditions(t0, lostUp(nil, nil), nil, nil)
	_, m := tr.conditions(t0.Add(30*time.Second), lostUp(nil, nil), nil, nil)
	for _, id := range wantLostIDs {
		if !hasID(m, id) {
			t.Errorf("%s is not managed: %v", id, m)
		}
	}
	// the block goes (LoST was removed): managed, with no condition, so the alarms end
	c, m := tr.conditions(t0.Add(time.Minute), up(), nil, nil)
	for _, id := range wantLostIDs {
		if !hasID(m, id) {
			t.Errorf("%s is not managed after the block went: %v", id, m)
		}
	}
	if ids(c) != "" {
		t.Errorf("%s", ids(c))
	}
	// and the state is gone: when it comes back it starts from a baseline and a fresh count of polls
	tr.conditions(t0.Add(2*time.Minute), lostUp(map[string]int64{"timeout": 90}, nil), nil, nil)
	if c, _ := tr.conditions(t0.Add(150*time.Second), lostUp(map[string]int64{"timeout": 90}, nil), nil, nil); ids(c) != "" {
		t.Errorf("%s", ids(c))
	}
	// later still, with the block gone for good, they are not managed any more
	if _, m := tr.conditions(t0.Add(time.Hour), up(), nil, nil); !hasID(m, "lost.unreachable") {
		t.Errorf("%v", m)
	}
	if _, m := tr.conditions(t0.Add(time.Hour+30*time.Second), up(), nil, nil); hasID(m, "lost.unreachable") {
		t.Errorf("%v", m)
	}
}

func TestAStaleStatusLeavesTheLostAlarmsAsTheyWere(t *testing.T) {
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	st, serr := lostUp(nil, nil), error(nil)
	st.Lost.Up, st.Lost.MetricsOK = false, false
	h := newHarnessWith(t, func(d *Deps) {
		d.Alarms = e
		d.Signalling = func() (sigstatus.Status, error) { return st, serr }
	})
	active := func() map[string]bool {
		m := map[string]bool{}
		for _, a := range e.Active() {
			m[a.ID] = true
		}
		return m
	}
	for i := 0; i < 3; i++ {
		_ = h.srv.SyncAlarms()
	}
	if !active()["lost.unreachable"] {
		t.Fatalf("%v", active())
	}
	serr = sigstatus.ErrStale
	for i := 0; i < 5; i++ {
		_ = h.srv.SyncAlarms()
	}
	if got := active(); !got["lost.unreachable"] || !got["signalling.status.unknown"] {
		t.Errorf("a stale status ended it: %v", got)
	}
	// stale polls are not polls: three good ones are still needed afterwards
	serr, st = nil, lostUp(nil, nil)
	_ = h.srv.SyncAlarms()
	_ = h.srv.SyncAlarms()
	if !active()["lost.unreachable"] {
		t.Errorf("two good polls cleared it")
	}
	_ = h.srv.SyncAlarms()
	if active()["lost.unreachable"] {
		t.Errorf("three good polls did not clear it")
	}
	// the block disappears while an alarm is raised: it ends
	st = lostUp(nil, nil)
	st.Lost.Up, st.Lost.MetricsOK = false, false
	for i := 0; i < 3; i++ {
		_ = h.srv.SyncAlarms()
	}
	if !active()["lost.unreachable"] {
		t.Fatal("not raised again")
	}
	st = up()
	_ = h.srv.SyncAlarms()
	if active()["lost.unreachable"] {
		t.Errorf("it stayed after LoST was removed")
	}
}

func TestLostAlarmsRaisedBeforeARestartOfTheManagementServiceAreHeldAndKeepTheirState(t *testing.T) {
	var tr sigTracker
	active := []alarm.Alarm{
		{ID: "lost.default_routing", Detail: "default routing: timeout, lost_default_noanswer since 11:00:00Z"},
		{ID: "lost.unmapped_uri", Detail: "LoST mapping: unmapped-uri since 11:00:00Z"},
		{ID: "lost.unreachable", Detail: "the LoST sidecar does not answer"},
	}
	tr.seed(t0, active)
	good := lostUp(nil, nil)
	// the first status after the restart: nothing ends at once
	c, m := tr.conditions(t0.Add(30*time.Second), good, nil, nil)
	if ids(c) != "lost.default_routing,lost.unmapped_uri,lost.unreachable" || !hasID(m, "lost.unreachable") {
		t.Errorf("%s %v", ids(c), m)
	}
	if got, _ := condOf(c, "lost.default_routing"); !strings.Contains(got.Detail, "timeout") || !strings.Contains(got.Detail, "lost_default_noanswer") {
		t.Errorf("%q", got.Detail)
	}
	// the sidecar alarm was raised: it needs three good polls (this was the first)
	if c, _ := tr.conditions(t0.Add(time.Minute), good, nil, nil); ids(c) != "lost.default_routing,lost.unmapped_uri,lost.unreachable" {
		t.Errorf("second good poll: %s", ids(c))
	}
	if c, _ := tr.conditions(t0.Add(90*time.Second), good, nil, nil); ids(c) != "lost.default_routing,lost.unmapped_uri" {
		t.Errorf("third good poll: %s", ids(c))
	}
	// held another full hold from the restart, then gone
	if c, _ := tr.conditions(t0.Add(10*time.Minute+time.Second), good, nil, nil); ids(c) != "lost.unmapped_uri" {
		t.Errorf("%s", ids(c))
	}
	if c, _ := tr.conditions(t0.Add(30*time.Minute+time.Second), good, nil, nil); ids(c) != "" {
		t.Errorf("%s", ids(c))
	}
}

// A call that could not overflow, and was an emergency call, is an emergency refusal.
func TestAnEmergencyCallThatCouldNotOverflowIsAnEmergencyRefusal(t *testing.T) {
	for _, c := range emergencyCounters {
		if c == "lost_overflow_unavailable_emergency" {
			return
		}
	}
	t.Error("lost_overflow_unavailable_emergency is not an emergency counter")
}

// An emergency call whose routing rule had a destination left and none that could take it is an emergency refusal too.
func TestAnEmergencyCallThatCouldNotMoveOnIsAnEmergencyRefusal(t *testing.T) {
	if !slices.Contains(emergencyCounters, "route_failover_unavailable_emergency") {
		t.Error("route_failover_unavailable_emergency is not an emergency counter")
	}
}
