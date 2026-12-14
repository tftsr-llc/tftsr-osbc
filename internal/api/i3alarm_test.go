// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/i3log/service"
	"github.com/tftsr-llc/tftsr-osbc/internal/i3log/spool"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

var wantI3IDs = []string{"i3log.status.unknown", "i3log.server_unreachable", "i3log.events_lost", "i3log.events_refused"}

func TestTheI3AlarmsAreInTheCatalogue(t *testing.T) {
	for id, sev := range map[string]alarm.Severity{"i3log.status.unknown": alarm.Major, "i3log.server_unreachable": alarm.Major,
		"i3log.events_lost": alarm.Critical, "i3log.events_refused": alarm.Major} {
		if d, ok := alarm.Lookup(id); !ok || d.Severity != sev {
			t.Errorf("%s: %+v %v", id, d, ok)
		}
	}
}

func i3Up(servers ...spool.ServerHealth) service.Status { return service.Status{Servers: servers} }

func keys(cs []alarm.Condition) (out []string) {
	for _, c := range cs {
		out = append(out, strings.TrimSuffix(c.ID+"/"+c.Key, "/"))
	}
	slices.Sort(out)
	return out
}

func TestTheI3AlarmsFollowTheStatus(t *testing.T) {
	var r i3Run
	look := func(at time.Duration, st service.Status, dropped int64) []string {
		t.Helper()
		cs, managed := r.conditions(t0.Add(at), st, nil, dropped)
		if !slices.Equal(managed, wantI3IDs) {
			t.Errorf("managed %v", managed)
		}
		return keys(cs)
	}
	ok := spool.ServerHealth{Name: "primary", Up: true}
	flaky := spool.ServerHealth{Name: "backup", ConsecutiveFailures: 2, LastError: "timeout"}
	down := spool.ServerHealth{Name: "backup", ConsecutiveFailures: 3, LastError: "timeout"}
	if got := look(0, i3Up(ok, flaky), 0); len(got) != 0 {
		t.Errorf("healthy, or two failures: %v", got)
	}
	if got := look(time.Second, i3Up(ok, down), 0); !slices.Equal(got, []string{"i3log.server_unreachable/backup"}) {
		t.Errorf("a server down: %v", got)
	}
	// lost by the spool, by the intake, or not copied by the signalling service: each rise is the alarm, held after the last
	st := i3Up(ok)
	st.Lost = 1
	if got := look(2*time.Second, st, 0); !slices.Equal(got, []string{"i3log.events_lost"}) {
		t.Errorf("lost: %v", got)
	}
	if got := look(20*time.Minute, st, 0); len(got) != 1 {
		t.Errorf("held: %v", got)
	}
	if got := look(40*time.Minute, st, 0); len(got) != 0 {
		t.Errorf("over: %v", got)
	}
	for name, change := range map[string]func(*service.Status, *int64){
		"rejected": func(s *service.Status, _ *int64) { s.Rejected = 1 },
		"dropped":  func(s *service.Status, _ *int64) { s.Dropped = 1 },
		"uncopied": func(_ *service.Status, d *int64) { *d = 4 },
	} {
		r = i3Run{}
		look(0, i3Up(ok), 0)
		s, d := i3Up(ok), int64(0)
		change(&s, &d)
		if got := look(time.Second, s, d); !slices.Equal(got, []string{"i3log.events_lost"}) {
			t.Errorf("%s: %v", name, got)
		}
	}
	r = i3Run{}
	look(0, i3Up(ok), 0)
	q := spool.ServerHealth{Name: "primary", Up: true, Quarantined: 2}
	if got := look(time.Second, i3Up(q), 0); !slices.Equal(got, []string{"i3log.events_refused/primary"}) {
		t.Errorf("refused: %v", got)
	}
}

// A status that is not current says nothing about what is over: only its own alarm is managed, and raised.
func TestAStaleI3StatusLeavesTheOtherAlarms(t *testing.T) {
	var r i3Run
	cs, managed := r.conditions(t0, service.Status{}, errors.New("it is old"), 0)
	if !slices.Equal(keys(cs), []string{"i3log.status.unknown"}) || !slices.Equal(managed, []string{"i3log.status.unknown"}) {
		t.Errorf("%v %v", keys(cs), managed)
	}
}

func TestTheServerRaisesAndEndsTheI3Alarms(t *testing.T) {
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	st, configured := i3Up(spool.ServerHealth{Name: "primary", ConsecutiveFailures: 5}), true
	dropped := int64(0)
	h := newHarnessWith(t, func(d *Deps) {
		d.Alarms = e
		d.I3 = func() (service.Status, bool, error) { return st, configured, nil }
		d.Signalling = func() (sigstatus.Status, error) {
			s := up()
			s.CountersOK, s.Counters = true, map[string]int64{"i3_dropped": dropped}
			return s, nil
		}
	})
	active := func() (out []string) {
		for _, a := range e.Active() {
			if strings.HasPrefix(a.ID, "i3log.") {
				out = append(out, strings.TrimSuffix(a.ID+"/"+a.Key, "/"))
			}
		}
		slices.Sort(out)
		return out
	}
	_ = h.srv.SyncAlarms()
	dropped = 2
	_ = h.srv.SyncAlarms()
	if got := active(); !slices.Equal(got, []string{"i3log.events_lost", "i3log.server_unreachable/primary"}) {
		t.Fatalf("%v", got)
	}
	configured = false // the section is gone: they end
	_ = h.srv.SyncAlarms()
	if got := active(); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

// The counts are since their processes started: what is there at the first look was not lost now (the management service restarted, not the record).
func TestARestartOfTheManagementServiceRaisesNoI3Alarm(t *testing.T) {
	var r i3Run
	st := i3Up(spool.ServerHealth{Name: "primary", Up: true, Quarantined: 7})
	st.Lost, st.Rejected, st.Dropped = 3, 2, 1
	cs, _ := r.conditions(t0, st, nil, 5)
	if len(cs) != 0 {
		t.Errorf("%v", keys(cs))
	}
	st.Lost = 4
	if cs, _ = r.conditions(t0.Add(time.Minute), st, nil, 5); !slices.Equal(keys(cs), []string{"i3log.events_lost"}) {
		t.Errorf("a later loss: %v", keys(cs))
	}
	// an alarm that was raised before the restart keeps its hold
	r = i3Run{}
	r.seed(t0, []alarm.Alarm{{ID: "i3log.events_lost"}, {ID: "i3log.events_refused", Key: "primary"}})
	if cs, _ = r.conditions(t0.Add(time.Minute), st, nil, 5); !slices.Equal(keys(cs), []string{"i3log.events_lost", "i3log.events_refused/primary"}) {
		t.Errorf("after a restart: %v", keys(cs))
	}
}

// A look without the signalling service's counters says nothing of them: they are not taken to be zero, and then to have risen.
func TestAMissingSignallingCountIsNotZero(t *testing.T) {
	var r i3Run
	r.conditions(t0, i3Up(), nil, 5)
	r.conditions(t0.Add(time.Minute), i3Up(), nil, -1)
	if cs, _ := r.conditions(t0.Add(2*time.Minute), i3Up(), nil, 5); len(cs) != 0 {
		t.Errorf("%v", keys(cs))
	}
}

// The detail says what lost them, so that what a caller can cause is told apart from a failing spool.
func TestTheLostAlarmSaysWhatLostThem(t *testing.T) {
	var r i3Run
	r.conditions(t0, i3Up(), nil, 0)
	cs, _ := r.conditions(t0.Add(time.Minute), i3Up(), nil, 1)
	if len(cs) != 1 || !strings.Contains(cs[0].Detail, "not copied by the signalling service") || strings.Contains(cs[0].Detail, "spool") {
		t.Errorf("%+v", cs)
	}
}
