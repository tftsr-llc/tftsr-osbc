// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
)

func TestTheAlarmsOfTheCDRServiceAreInTheCatalogue(t *testing.T) {
	want := map[string]alarm.Severity{"cdr.write.failing": alarm.Major, "cdr.records.lost": alarm.Major, "cdr.status.unknown": alarm.Major}
	for id, sev := range want {
		if d, ok := alarm.Lookup(id); !ok || d.Severity != sev || !slices.Contains(cdrIDs, id) {
			t.Errorf("%s: %+v %v", id, d, ok)
		}
	}
	if len(cdrIDs) != len(want) {
		t.Errorf("%v", cdrIDs)
	}
}

func TestAStoreThatCannotBeWrittenRaisesAnAlarmAndItEndsWhenItCan(t *testing.T) {
	var r cdrRun
	look := func(after time.Duration, st cdr.Status, dropped int64) []string {
		c, managed := r.conditions(tc0.Add(after), st, nil, dropped)
		if !slices.Equal(managed, cdrIDs) {
			t.Fatal(managed)
		}
		return keys(c)
	}
	if got := look(0, cdr.Status{}, 0); len(got) != 0 {
		t.Fatal(got)
	}
	if got := look(time.Second, cdr.Status{Failing: true}, 0); !slices.Equal(got, []string{"cdr.write.failing"}) {
		t.Fatal(got)
	}
	if got := look(time.Minute, cdr.Status{}, 0); len(got) != 0 {
		t.Fatal("it does not end", got)
	}
	// a queue the service cannot read is as bad: the records expire in it
	if got := look(2*time.Minute, cdr.Status{QueueDown: true}, 0); !slices.Equal(got, []string{"cdr.write.failing"}) {
		t.Fatal(got)
	}
}

func TestRecordsThatWereDroppedRaiseAnAlarmThatIsHeld(t *testing.T) {
	var r cdrRun
	look := func(after time.Duration, st cdr.Status, dropped int64) []string {
		c, _ := r.conditions(tc0.Add(after), st, nil, dropped)
		return keys(c)
	}
	if got := look(0, cdr.Status{}, 5); len(got) != 0 {
		t.Fatal("what was counted before the first look is raised", got)
	}
	if got := look(time.Second, cdr.Status{}, 6); !slices.Equal(got, []string{"cdr.records.lost"}) {
		t.Fatal(got)
	}
	if got := look(31*time.Minute, cdr.Status{}, 6); len(got) != 0 {
		t.Fatal(got)
	}
	// entries of the queue that were not records
	if got := look(40*time.Minute, cdr.Status{Bad: 1}, 6); !slices.Equal(got, []string{"cdr.records.lost"}) {
		t.Fatal(got)
	}
	// a count that is not known is not zero, and the hold ends
	if got := look(80*time.Minute, cdr.Status{Bad: 1}, -1); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestAStatusThatIsNotThereSaysOnlyThatForTheCDRService(t *testing.T) {
	var r cdrRun
	c, managed := r.conditions(tc0, cdr.Status{}, errors.New("no file"), 0)
	if !slices.Equal(keys(c), []string{"cdr.status.unknown"}) || !slices.Equal(managed, []string{"cdr.status.unknown"}) {
		t.Fatalf("%v %v", keys(c), managed)
	}
}

func TestAnAlarmOfTheCDRServiceIsHeldAcrossARestartOfTheManagementService(t *testing.T) {
	var r cdrRun
	r.seed(tc0, []alarm.Alarm{{ID: "cdr.records.lost"}})
	c, _ := r.conditions(tc0.Add(time.Minute), cdr.Status{}, nil, 0)
	if !slices.Equal(keys(c), []string{"cdr.records.lost"}) {
		t.Errorf("%v", keys(c))
	}
}
