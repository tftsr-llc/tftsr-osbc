// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
)

func TestTheAlarmsOfTheRecordingClientAreInTheCatalogue(t *testing.T) {
	want := map[string]alarm.Severity{"siprec.status.unknown": alarm.Major, "siprec.unrecorded": alarm.Critical, "siprec.no_server": alarm.Major}
	for id, sev := range want {
		if d, ok := alarm.Lookup(id); !ok || d.Severity != sev || !slices.Contains(siprecIDs, id) {
			t.Errorf("%s: %+v %v", id, d, ok)
		}
	}
	if len(siprecIDs) != len(want) {
		t.Errorf("%v", siprecIDs)
	}
}

func TestACallThatWentOnUnrecordedRaisesAnAlarmAndItEnds(t *testing.T) {
	var r siprecRun
	look := func(after time.Duration, s siprec.Stats) []string {
		c, managed := r.conditions(tc0.Add(after), siprec.ServiceStatus{Time: tc0, Stats: s}, nil)
		if !slices.Equal(managed, siprecIDs) {
			t.Fatal(managed)
		}
		return keys(c)
	}
	if got := look(0, siprec.Stats{Unrecorded: 2, Refused: 1}); len(got) != 0 {
		t.Fatal("what was counted before the first look is raised", got)
	}
	if got := look(time.Second, siprec.Stats{Unrecorded: 3, Refused: 2}); !slices.Equal(got, []string{"siprec.no_server", "siprec.unrecorded"}) {
		t.Fatal(got)
	}
	if got := look(31*time.Minute, siprec.Stats{Unrecorded: 3, Refused: 2}); len(got) != 0 {
		t.Fatal(got)
	}
	// a service that started again counts from zero: what it has now is new
	if got := look(40*time.Minute, siprec.Stats{Unrecorded: 1}); !slices.Equal(got, []string{"siprec.unrecorded"}) {
		t.Fatal(got)
	}
}

func TestAnAlarmOfTheRecordingClientIsHeldAcrossARestartOfTheManagementService(t *testing.T) {
	var r siprecRun
	r.seed(tc0, []alarm.Alarm{{ID: "siprec.unrecorded"}, {ID: "siprec.no_server"}})
	c, _ := r.conditions(tc0.Add(time.Minute), siprec.ServiceStatus{Time: tc0}, nil)
	if !slices.Equal(keys(c), []string{"siprec.no_server", "siprec.unrecorded"}) {
		t.Errorf("%v", keys(c))
	}
}

func TestAStatusThatIsNotThereSaysOnlyThatForTheRecordingClient(t *testing.T) {
	var r siprecRun
	c, managed := r.conditions(tc0, siprec.ServiceStatus{}, errors.New("gone"))
	if !slices.Equal(keys(c), []string{"siprec.status.unknown"}) || !slices.Equal(managed, []string{"siprec.status.unknown"}) {
		t.Errorf("%v %v", keys(c), managed)
	}
}

func TestNoSIPRECSectionEndsTheAlarms(t *testing.T) {
	s := &Server{}
	s.deps.SIPREC = func() (siprec.ServiceStatus, bool, error) { return siprec.ServiceStatus{}, false, nil }
	c, ids := s.siprecConditions()
	if len(c) != 0 || !slices.Equal(ids, siprecIDs) {
		t.Errorf("%v %v", c, ids)
	}
}
