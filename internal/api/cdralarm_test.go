// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"slices"
	"strings"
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
		c, managed := r.conditions(tc0.Add(after), st, nil, cdrCounts{known: dropped >= 0, dropped: uint64(max(dropped, 0))})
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
		c, _ := r.conditions(tc0.Add(after), st, nil, cdrCounts{known: dropped >= 0, dropped: uint64(max(dropped, 0))})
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
	c, managed := r.conditions(tc0, cdr.Status{}, errors.New("no file"), cdrCounts{})
	if !slices.Equal(keys(c), []string{"cdr.status.unknown"}) || !slices.Equal(managed, []string{"cdr.status.unknown"}) {
		t.Fatalf("%v %v", keys(c), managed)
	}
}

func TestAnAlarmOfTheCDRServiceIsHeldAcrossARestartOfTheManagementService(t *testing.T) {
	var r cdrRun
	r.seed(tc0, []alarm.Alarm{{ID: "cdr.records.lost"}})
	c, _ := r.conditions(tc0.Add(time.Minute), cdr.Status{}, nil, cdrCounts{known: true})
	if !slices.Equal(keys(c), []string{"cdr.records.lost"}) {
		t.Errorf("%v", keys(c))
	}
}

// The alarm says which loss it was and how many records, and nothing of the losses that did not happen.
func TestTheAlarmOfALostRecordSaysWhatIsKnownOfIt(t *testing.T) {
	const flood, unmade, waited, bad = "over the limit", "no data of the call", "waited in the queue", "were not records"
	for _, c := range []struct {
		name string
		n    cdrCounts
		bad  uint64
		want map[string]string
	}{
		{"a flood", cdrCounts{known: true, dropped: 12}, 0, map[string]string{flood: "12 "}},
		{"a takeover", cdrCounts{known: true, unmade: 39}, 0, map[string]string{unmade: "39 "}},
		{"the service was away", cdrCounts{known: true, expired: 1}, 0, map[string]string{waited: "1 "}},
		{"a bad entry", cdrCounts{known: true}, 2, map[string]string{bad: "2 "}},
		{"two at once", cdrCounts{known: true, dropped: 3, unmade: 4}, 0, map[string]string{flood: "3 ", unmade: "4 "}},
	} {
		var r cdrRun
		r.conditions(tc0, cdr.Status{}, nil, cdrCounts{known: true})
		got, _ := r.conditions(tc0.Add(time.Second), cdr.Status{Bad: c.bad}, nil, c.n)
		if !slices.Equal(keys(got), []string{"cdr.records.lost"}) {
			t.Errorf("%s: %v", c.name, keys(got))
			continue
		}
		for _, w := range []string{flood, unmade, waited, bad} {
			n, want := c.want[w]
			if strings.Contains(got[0].Detail, w) != want || !strings.Contains(got[0].Detail, n) {
				t.Errorf("%s: %q (%s)", c.name, got[0].Detail, w)
			}
		}
	}
}

// With less than 128 MB of shared memory the queue keeps a finished call for a minute, not for two: whoever reads the alarm must not think there is more time.
func TestTheAlarmsSayHowLongTheQueueKeepsACall(t *testing.T) {
	var r cdrRun
	r.conditions(tc0, cdr.Status{}, nil, cdrCounts{known: true})
	for name, st := range map[string]cdr.Status{"the store": {Failing: true}, "the queue": {QueueDown: true}} {
		got, _ := r.conditions(tc0.Add(time.Second), st, nil, cdrCounts{known: true, expired: 1})
		if len(got) != 2 {
			t.Fatalf("%s: %v", name, keys(got))
		}
		for _, c := range got {
			if !strings.Contains(c.Detail, "one minute with less than 128 MB of shared memory") {
				t.Errorf("%s: %s: %q", name, c.ID, c.Detail)
			}
		}
	}
}

// The number is that of the whole time the alarm is up, and starts again with the next one. A signalling service that started again counts from zero: nothing is counted twice.
func TestTheAlarmOfLostRecordsCountsEveryOne(t *testing.T) {
	var r cdrRun
	at := func(after time.Duration, n cdrCounts) string {
		c, _ := r.conditions(tc0.Add(after), cdr.Status{}, nil, n)
		if len(c) == 0 {
			return ""
		}
		return c[0].Detail
	}
	u := func(n uint64) cdrCounts { return cdrCounts{known: true, unmade: n} }
	at(0, u(100))
	at(time.Minute, u(120))
	if d := at(2*time.Minute, u(539)); !strings.Contains(d, "439 ") {
		t.Errorf("%q", d)
	}
	if d := at(3*time.Minute, u(1)); !strings.Contains(d, "440 ") {
		t.Errorf("after a restart: %q", d)
	}
	if d := at(4*time.Minute, cdrCounts{}); !strings.Contains(d, "440 ") {
		t.Errorf("with counts that are not known: %q", d)
	}
	if d := at(60*time.Minute, u(1)); d != "" {
		t.Errorf("it does not end: %q", d)
	}
	if d := at(61*time.Minute, u(3)); !strings.Contains(d, "2 ") || strings.Contains(d, "442") {
		t.Errorf("the next alarm: %q", d)
	}
	if d := at(120*time.Minute, u(8)); !strings.Contains(d, " 5 of calls") { // nothing was looked at in between
		t.Errorf("the alarm after a gap: %q", d)
	}
}
