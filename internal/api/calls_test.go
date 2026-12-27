// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// The calls that are up, oldest first, so that a person can find a dead one and end it by its Call-ID.
func TestTheCallsThatAreUpAreListed(t *testing.T) {
	var fail error
	var at time.Time
	h := newHarnessWith(t, func(d *Deps) {
		now := d.Now
		d.Calls = func() (sigstatus.Dialogs, error) {
			at = now()
			return sigstatus.Dialogs{Time: at, Calls: []sigstatus.Call{
				{CallID: "ringing@h", Source: "192.0.2.7", Started: at.Add(-2 * time.Minute)},
				{CallID: "new@h", Trunk: "carrier-b", Answered: at.Add(-time.Minute)},
				{CallID: "old@h", Trunk: "carrier-a", Answered: at.Add(-13 * time.Hour)},
			}}, fail
		}
	})
	for _, who := range []string{"alice", "oscar", "vera"} {
		res := h.do("GET", "/v1/calls", h.login(who), nil)
		if res.status != 200 {
			t.Fatalf("%s: %d %s", who, res.status, res.body)
		}
		s := string(res.body)
		o, n, r := strings.Index(s, "old@h"), strings.Index(s, "new@h"), strings.Index(s, "ringing@h")
		if o < 0 || o >= n || n >= r || !strings.Contains(s, `"to_trunk":"carrier-a"`) || !strings.Contains(s, `"age_seconds":46800`) || strings.Count(s, "age_seconds") != 3 || !strings.Contains(s, `"source":"192.0.2.7"`) || !strings.Contains(s, `"ringing":true`) || !strings.Contains(s, `"age_seconds":120`) || strings.Count(s, `"ringing"`) != 1 {
			t.Errorf("%s: %s", who, s)
		}
	}
	if res := h.do("GET", "/v1/calls", "", nil); res.status != 401 {
		t.Errorf("no token: %d", res.status)
	}
	fail = errors.New("stale")
	if res := h.do("GET", "/v1/calls", h.login("alice"), nil); res.status != 503 {
		t.Errorf("a listing that is not current: %d %s", res.status, res.body)
	}
}

// A hard number of calls that is reached refuses the next one, a 911 call included: that is an alarm. A paid license's number is not hard for 911.
func TestAFullHardCallLimitIsAnAlarm(t *testing.T) {
	up := 0
	lic := LicenseStatus{State: "active", Edition: "community", MaxSessions: 5}
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	var stale error
	h := newHarnessWith(t, func(d *Deps) {
		now := d.Now
		d.Alarms = e
		d.License = func() LicenseStatus { return lic }
		d.Signalling = func() (sigstatus.Status, error) {
			return sigstatus.Status{Time: now(), Kamailio: sigstatus.Service{Present: true, Active: true}, Dialogs: &sigstatus.DialogsInfo{Time: now(), Count: up}}, stale
		}
	})
	full := func() bool {
		if err := h.srv.SyncAlarms(); err != nil {
			t.Fatal(err)
		}
		for _, a := range e.Active() {
			if a.ID == "license.calls.full" {
				return true
			}
		}
		return false
	}
	for _, c := range []struct {
		up   int
		lic  LicenseStatus
		want bool
	}{
		{4, lic, false}, {5, lic, true},
		{5, LicenseStatus{State: "active", Edition: "business", MaxSessions: 5}, false},
		{5, LicenseStatus{State: "active", Edition: "evaluation", MaxSessions: 100}, true},
		{2, LicenseStatus{State: "active", Edition: "lab", MaxSessions: 2}, true},
		{5, LicenseStatus{State: "unknown"}, false},
	} {
		up, lic = c.up, c.lic
		if got := full(); got != c.want {
			t.Errorf("%d calls, %s %d: %v", c.up, c.lic.Edition, c.lic.MaxSessions, got)
		}
	}
	// a status that is not current says nothing: the alarm stays
	up, lic = 5, LicenseStatus{State: "active", Edition: "community", MaxSessions: 5}
	full()
	stale, up = errors.New("stale"), 0
	if !full() {
		t.Error("the alarm ended without knowing")
	}
}

// Calls that ring for long are an alarm that says how many, and from where.
func TestCallsRingingLongAreAnAlarm(t *testing.T) {
	long := []sigstatus.Ringing{{Source: "192.0.2.2", Calls: 2}, {Source: "192.0.2.1", Calls: 1}}
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, func(d *Deps) {
		now := d.Now
		d.Alarms = e
		d.Signalling = func() (sigstatus.Status, error) {
			return sigstatus.Status{Time: now(), Kamailio: sigstatus.Service{Present: true, Active: true}, RingingLong: &long}, nil
		}
	})
	detail := func() string {
		if err := h.srv.SyncAlarms(); err != nil {
			t.Fatal(err)
		}
		for _, a := range e.Active() {
			if a.ID == "calls.ringing.long" {
				return a.Detail
			}
		}
		return ""
	}
	if got := detail(); !strings.Contains(got, "3 calls") || !strings.Contains(got, "2 from 192.0.2.2") || !strings.Contains(got, "1 from 192.0.2.1") {
		t.Errorf("%q", got)
	}
	long = []sigstatus.Ringing{}
	if got := detail(); got != "" {
		t.Errorf("the alarm stays: %q", got)
	}
}
