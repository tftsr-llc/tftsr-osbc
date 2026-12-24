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
	want := map[string]alarm.Severity{"siprec.status.unknown": alarm.Major, "siprec.unrecorded": alarm.Critical, "siprec.no_server": alarm.Major, "siprec.calls.not_recorded": alarm.Major, "siprec.ports.unknown": alarm.Minor}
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

// How many calls are not recorded now is said in plain words, for as long as there are any. The number is rounded when it is large: every new wording is written to disk.
func TestTheCallsThatAreNotRecordedAreCountedInTheAlarm(t *testing.T) {
	for _, c := range []struct {
		st   siprec.Stats
		want string
	}{
		{siprec.Stats{PortsFull: true}, ""},
		{siprec.Stats{NotRecorded: 1}, "1 call that is to be recorded is up and is not recorded: every try so far failed, or the recording lost its audio"},
		{siprec.Stats{Unheard: 1, UnheardEmergency: 1}, "1 call that is recorded (an emergency call) uses a codec that the recording server did not take: its recording may have no sound"},
		{siprec.Stats{Unheard: 25, UnheardEmergency: 2}, "more than 20 calls that are recorded (2 are emergency calls) use a codec that the recording server did not take: their recordings may have no sound"},
		{siprec.Stats{NotRecorded: 1, Unheard: 3}, "1 call that is to be recorded is up and is not recorded: every try so far failed, or the recording lost its audio; 3 calls that are recorded use a codec that the recording server did not take: their recordings may have no sound"},
		{siprec.Stats{NotRecorded: 15, NotRecordedEmergency: 1}, "15 calls that are to be recorded are up and are not recorded (1 is an emergency call): every try so far failed, or the recording lost its audio"},
		{siprec.Stats{NotRecorded: 137, NotRecordedEmergency: 20, PortsFull: true}, "more than 130 calls that are to be recorded are up and are not recorded (20 are emergency calls): recording holds as many media ports as it may, " +
			"or too few are free (they are kept for calls)"},
	} {
		var r siprecRun
		got, managed := r.conditions(tc0, siprec.ServiceStatus{Time: tc0, Stats: c.st}, nil)
		if !slices.Contains(managed, "siprec.calls.not_recorded") {
			t.Fatal("the alarm would never end")
		}
		if c.want == "" {
			if len(got) != 0 {
				t.Errorf("%+v", got)
			}
			continue
		}
		if len(got) != 1 || got[0].ID != "siprec.calls.not_recorded" || got[0].Detail != c.want {
			t.Errorf("%+v, want %q", got, c.want)
		}
	}
}

func TestPortsThatCannotBeCountedAreSaid(t *testing.T) {
	var r siprecRun
	c, _ := r.conditions(tc0, siprec.ServiceStatus{Time: tc0, Stats: siprec.Stats{PortsUnknown: true}}, nil)
	if len(c) != 1 || c[0].ID != "siprec.ports.unknown" || c[0].Detail == "" {
		t.Errorf("%+v", c)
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
