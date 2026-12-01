// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

func ids(cs []alarm.Condition) string {
	var out []string
	for _, c := range cs {
		k := c.ID
		if c.Key != "" {
			k += "/" + c.Key
		}
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func up() sigstatus.Status {
	return sigstatus.Status{Version: 1, Kamailio: sigstatus.Service{Present: true, Active: true, State: "active"}, Relay: sigstatus.Service{Present: true, Active: true, State: "active"},
		CountersOK: true, Counters: map[string]int64{}}
}

func TestADownServiceAndAMissingStatusAreAlarms(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	if c, m := tr.conditions(now, up(), nil, nil); ids(c) != "" || len(m) < 5 {
		t.Errorf("a healthy service: %s %v", ids(c), m)
	}
	st := up()
	st.Kamailio = sigstatus.Service{Present: true, State: "failed"}
	st.Relay = sigstatus.Service{Present: true, State: "inactive"}
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "media.relay.down,signalling.down" {
		t.Errorf("%s", ids(c))
	}
	st.Relay = sigstatus.Service{} // a relay on another host has no unit here
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "signalling.down" {
		t.Errorf("%s", ids(c))
	}
	for _, err := range []error{sigstatus.ErrStale, errors.New("no such file")} {
		c, m := tr.conditions(now, sigstatus.Status{}, err, nil)
		if len(m) != 1 || m[0] != "signalling.status.unknown" || ids(c) != "signalling.status.unknown" {
			t.Errorf("%v: %s %v", err, ids(c), m)
		}
	}
}

func TestARestartLoopIsSeenFromTheCountOfRestarts(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	st.Kamailio.Restarts = 5
	tr.conditions(now, st, nil, nil) // the first look is the baseline: restarts from before are not a loop
	for i := 1; i <= 2; i++ {
		now = now.Add(time.Minute)
		st.Kamailio.Restarts++
		if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "" {
			t.Fatalf("restart %d: %s", i, ids(c))
		}
	}
	now = now.Add(time.Minute)
	st.Kamailio.Restarts++
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "signalling.restarting" {
		t.Fatalf("the third: %s", ids(c))
	}
	// it ends when the restarts stop and the window passes
	now = now.Add(restartWindow + time.Minute)
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "" {
		t.Errorf("after the window: %s", ids(c))
	}
	// a count that fell is a manual restart of systemd's counter, not a loop
	st.Kamailio.Restarts = 0
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "" {
		t.Errorf("%s", ids(c))
	}
}

func TestARefusedEmergencyCallIsAnAlarmForAWhile(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	st.Counters = map[string]int64{"emergency_refused_cap": 4, "cac_refused": 100} // before this service looked: a baseline, and other counters do not count
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "" {
		t.Fatalf("the baseline: %s", ids(c))
	}
	now = now.Add(30 * time.Second)
	st.Counters = map[string]int64{"emergency_refused_cap": 6, "cac_refused": 200}
	c, _ := tr.conditions(now, st, nil, nil)
	if ids(c) != "emergency.refused" || !strings.Contains(c[0].Detail, "emergency_refused_cap +2") {
		t.Fatalf("%s %+v", ids(c), c)
	}
	now = now.Add(emergencyHold - time.Minute)
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "emergency.refused" {
		t.Errorf("held: %s", ids(c))
	}
	now = now.Add(2 * time.Minute)
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "" {
		t.Errorf("after the hold: %s", ids(c))
	}
	// a counter that fell: the signalling service restarted; not a refusal
	st.Counters = map[string]int64{"emergency_refused_cap": 0}
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "" {
		t.Errorf("%s", ids(c))
	}
	// counters that could not be read are unknown: an alarm says so, and an emergency alarm in its hold is not cleared by it
	st.CountersOK, st.Counters = false, nil
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "signalling.counters.unknown" {
		t.Errorf("%s", ids(c))
	}
}

func TestARefusalRightAfterARestartOfTheSignallingServiceIsSeen(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	st.Counters = map[string]int64{"tls_gate_refused_emergency": 3}
	tr.conditions(now, st, nil, nil)
	now = now.Add(time.Hour) // an hour later: it restarted, and two emergency calls were refused before its first probe passed
	st.Counters = map[string]int64{"tls_gate_refused_emergency": 2}
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "emergency.refused" {
		t.Errorf("%s", ids(c))
	}
	// the alarm is held while the counters cannot be read
	now = now.Add(time.Minute)
	st.CountersOK = false
	c, m := tr.conditions(now, st, nil, nil)
	if !strings.Contains(ids(c), "emergency.refused") {
		t.Errorf("held: %s", ids(c))
	}
	_ = m
}

func TestAfterARestartOfTheManagementServiceWhatWasRaisedIsNotClearedAtOnce(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	tr.seed(now, []alarm.Alarm{{ID: "emergency.refused", Detail: "x +1 (11:59:00Z) (11:58:00Z)"}, {ID: "trunk.tls", Key: "pbx"}, {ID: "signalling.restarting"}})
	st := up()
	st.TLSKnown = true
	trunks := []string{"pbx"}
	c, _ := tr.conditions(now, st, nil, trunks)
	if ids(c) != "emergency.refused,signalling.restarting,trunk.tls/pbx" {
		t.Errorf("%s", ids(c))
	}
	for _, x := range c {
		if x.ID == "emergency.refused" && strings.Count(x.Detail, "(") != 1 {
			t.Errorf("the time was added again: %q", x.Detail)
		}
	}
	// seeding is once: a second call changes nothing
	tr.seed(now.Add(time.Hour), nil)
	// and they end when their conditions have passed
	now = now.Add(restartWindow + emergencyHold)
	st.TLSOK = []string{"pbx|203.0.113.5:5061"}
	st.TLSKnown = true
	if c, _ := tr.conditions(now, st, nil, trunks); ids(c) != "" {
		t.Errorf("%s", ids(c))
	}
}

func TestATLSTableThatIsNotThereSpeaksForNothingUnlessThereAreNoTLSTrunks(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up() // TLSKnown false: no table
	has := func(m []string, id string) bool {
		for _, x := range m {
			if x == id {
				return true
			}
		}
		return false
	}
	if _, m := tr.conditions(now, st, nil, []string{"pbx"}); has(m, "trunk.tls") {
		t.Error("trunk.tls is managed with no table to say anything about the trunks")
	}
	if _, m := tr.conditions(now, st, nil, nil); !has(m, "trunk.tls") {
		t.Error("with no TLS trunk a leftover alarm for one could never clear")
	}
}

func TestATLSTrunkWithNoVerifiedAddressIsAnAlarmAfterAMinute(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	trunks := []string{"pbx", "carrier"}
	st.TLSKnown = true
	st.TLSOK = []string{"carrier|203.0.113.5:5061"}
	if c, _ := tr.conditions(now, st, nil, trunks); ids(c) != "" {
		t.Fatalf("at the start: %s", ids(c))
	}
	now = now.Add(tlsMissingFor)
	if c, _ := tr.conditions(now, st, nil, trunks); ids(c) != "trunk.tls/pbx" {
		t.Fatalf("%s", ids(c))
	}
	st.TLSOK = append(st.TLSOK, "pbx") // an entry of a trunk without alternates is the trunk's name
	if c, _ := tr.conditions(now, st, nil, trunks); ids(c) != "" {
		t.Errorf("verified: %s", ids(c))
	}
	// a trunk that left the configuration is forgotten
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "" || len(tr.missingFrom) != 0 {
		t.Errorf("%s %v", ids(c), tr.missingFrom)
	}
}

func TestTheSignallingAlarmsAreSyncedOnlyWhileTheStatusIsCurrent(t *testing.T) {
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	st, serr := up(), error(nil)
	st.Kamailio = sigstatus.Service{Present: true, State: "failed"}
	st.CountersOK = false
	h := newHarnessWith(t, func(d *Deps) {
		d.Alarms = e
		d.Signalling = func() (sigstatus.Status, error) { return st, serr }
	})
	_ = h.srv.SyncAlarms()
	if a := e.Active(); len(a) != 1 || a[0].ID != "signalling.down" {
		t.Fatalf("%+v", a)
	}
	// the status goes stale: the alarm that was raised stays, and the missing status is itself an alarm
	serr = sigstatus.ErrStale
	_ = h.srv.SyncAlarms()
	got := map[string]bool{}
	for _, a := range e.Active() {
		got[a.ID] = true
	}
	if !got["signalling.down"] || !got["signalling.status.unknown"] {
		t.Errorf("%v", got)
	}
	// the status is current and the service is up: both end
	serr, st = nil, up()
	_ = h.srv.SyncAlarms()
	if a := e.Active(); len(a) != 0 {
		t.Errorf("%+v", a)
	}
	for _, id := range append(append([]string(nil), signallingIDs...), "trunk.tls") {
		if _, ok := alarm.Lookup(id); !ok {
			t.Errorf("%s is not in the catalogue", id)
		}
	}
}
