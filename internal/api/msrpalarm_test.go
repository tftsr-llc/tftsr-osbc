// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/crl"
	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
)

func TestTheAlarmsOfTheMSRPRelayAreInTheCatalogue(t *testing.T) {
	want := map[string]alarm.Severity{"msrp.status.unknown": alarm.Major, "msrp.sessions.refused": alarm.Critical, "msrp.sessions.high": alarm.Major,
		"msrp.connect.failed": alarm.Major, "msrp.tls.refused": alarm.Minor, "msrp.revocation.unchecked": alarm.Major}
	for id, sev := range want {
		if d, ok := alarm.Lookup(id); !ok || d.Severity != sev || !slices.Contains(msrpIDs, id) {
			t.Errorf("%s: %+v %v", id, d, ok)
		}
	}
	if len(msrpIDs) != len(want) {
		t.Errorf("%v", msrpIDs)
	}
}

func TestTheRelaysCountsRaiseAlarmsAndTheyEnd(t *testing.T) {
	var r msrpRun
	look := func(after time.Duration, s msrp.Stats) []string {
		c, managed := r.conditions(tc0.Add(after), msrp.Status{MaxSessions: 10, Stats: s}, nil, nil)
		if !slices.Equal(managed, msrpIDs) {
			t.Fatal(managed)
		}
		return keys(c)
	}
	if got := look(0, msrp.Stats{RefusedFull: 3, DialFailed: 1, RefusedTLS: 9, Sessions: 8}); len(got) != 0 {
		t.Fatal("what was counted before the first look is raised", got)
	}
	got := look(time.Second, msrp.Stats{RefusedFull: 4, DialFailed: 2, RefusedTLS: 10, Sessions: 9})
	if !slices.Equal(got, []string{"msrp.connect.failed", "msrp.sessions.high", "msrp.sessions.refused", "msrp.tls.refused"}) {
		t.Fatal(got)
	}
	if got := look(31*time.Minute, msrp.Stats{RefusedFull: 4, DialFailed: 2, RefusedTLS: 10}); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestARaisedAlarmOfTheRelayIsHeldAcrossARestartOfTheManagementService(t *testing.T) {
	var r msrpRun
	r.seed(tc0, []alarm.Alarm{{ID: "msrp.sessions.refused"}, {ID: "msrp.connect.failed"}, {ID: "msrp.tls.refused"}})
	c, _ := r.conditions(tc0.Add(time.Minute), msrp.Status{MaxSessions: 10}, nil, nil)
	if !slices.Equal(keys(c), []string{"msrp.connect.failed", "msrp.sessions.refused", "msrp.tls.refused"}) {
		t.Errorf("%v", keys(c))
	}
}

func TestAStatusThatIsNotThereSaysOnlyThat(t *testing.T) {
	var r msrpRun
	c, managed := r.conditions(tc0, msrp.Status{}, errors.New("gone"), nil)
	if !slices.Equal(keys(c), []string{"msrp.status.unknown"}) || !slices.Equal(managed, []string{"msrp.status.unknown"}) {
		t.Errorf("%v %v", keys(c), managed)
	}
}

// The relay's own view of a list: one it cannot read, or one the installer says is good and the relay does not hold.
func TestARevocationListTheRelayDoesNotHoldIsAnAlarm(t *testing.T) {
	var r msrpRun
	st := msrp.Status{MaxSessions: 10, Lists: []msrp.ListState{
		{Context: "fine", Loaded: true},
		{Context: "broken", Loaded: true, Error: "it cannot be read as revocation lists"},
		{Context: "hidden"},
		{Context: "unfetched"},
	}}
	good := []crl.Entry{{Context: "fine", State: crl.Valid, Live: true}, {Context: "hidden", State: crl.Stale, Live: true}, {Context: "unfetched", State: crl.Missing, Live: true}}
	c, _ := r.conditions(tc0, st, nil, good)
	if !slices.Equal(keys(c), []string{"msrp.revocation.unchecked/broken", "msrp.revocation.unchecked/hidden"}) {
		t.Fatalf("%v", keys(c))
	}
	if !strings.Contains(c[0].Detail, "stays in force") || !strings.Contains(c[1].Detail, "not checked") {
		t.Errorf("%q / %q", c[0].Detail, c[1].Detail)
	}
}

func TestTheRelaysMetrics(t *testing.T) {
	var p prom
	s := &Server{}
	s.deps.MSRP = func() (msrp.Status, bool, error) {
		return msrp.Status{MaxSessions: 10, Stats: msrp.Stats{Sessions: 2, Opened: 5, RefusedFull: 1}, Lists: []msrp.ListState{{Context: "psap", Loaded: true}, {Context: "bad name\n"}}}, true, nil
	}
	s.msrpMetrics(&p)
	out := p.text()
	for _, want := range []string{"osbc_msrp_up 1\n", "osbc_msrp_sessions 2\n", "osbc_msrp_sessions_limit 10\n", "osbc_msrp_sessions_opened_total 5\n", `osbc_msrp_refused_total{reason="full"} 1` + "\n", `osbc_msrp_revocation_list_loaded{context="psap"} 1` + "\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "bad name") {
		t.Error("a name no configuration could have is a label")
	}
	s.deps.MSRP = func() (msrp.Status, bool, error) { return msrp.Status{}, true, errors.New("gone") }
	p = prom{}
	s.msrpMetrics(&p)
	if out := p.text(); !strings.Contains(out, "osbc_msrp_up 0\n") || strings.Contains(out, "osbc_msrp_sessions ") {
		t.Errorf("%s", out)
	}
	s.deps.MSRP = func() (msrp.Status, bool, error) { return msrp.Status{}, false, nil }
	p = prom{}
	s.msrpMetrics(&p)
	if len(p.fams) != 0 {
		t.Error("metrics without a relay")
	}
}

func TestSessionsHighDoesNotFlapAtTheEdge(t *testing.T) {
	var r msrpRun
	high := func(n int) bool {
		c, _ := r.conditions(tc0, msrp.Status{MaxSessions: 100, Stats: msrp.Stats{Sessions: n}}, nil, nil)
		return slices.Contains(keys(c), "msrp.sessions.high")
	}
	for i, step := range []struct {
		n    int
		want bool
	}{{89, false}, {90, true}, {89, true}, {80, true}, {79, false}, {89, false}} {
		if got := high(step.n); got != step.want {
			t.Errorf("step %d, %d sessions: %v", i, step.n, got)
		}
	}
	r = msrpRun{}
	r.seed(tc0, []alarm.Alarm{{ID: "msrp.sessions.high"}})
	if !high(85) {
		t.Error("an alarm raised before a restart ended inside the margin")
	}
}

func TestAListThatEndedWhileTheRelayHeldItIsAnAlarm(t *testing.T) {
	var r msrpRun
	st := msrp.Status{Lists: []msrp.ListState{{Context: "old", NextUpdate: tc0.Add(-time.Minute)}}}
	if c, _ := r.conditions(tc0, st, nil, nil); !slices.Equal(keys(c), []string{"msrp.revocation.unchecked/old"}) {
		t.Errorf("%v", keys(c))
	}
}
