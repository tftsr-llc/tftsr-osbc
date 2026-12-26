// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

// A call older than max_call_seconds goes on and is an alarm that names it, for as long as it is up.
func TestALongCallIsAnAlarmWhileItIsUp(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	long := []string{"a@198.51.100.1", "b@198.51.100.1"}
	st.LongCalls = &long
	c, managed := tr.conditions(now, st, nil, nil)
	if ids(c) != "calls.long" || !strings.Contains(c[0].Detail, "a@198.51.100.1") || !strings.Contains(c[0].Detail, "2 ") {
		t.Fatalf("%s %+v", ids(c), c)
	}
	if !strings.Contains(strings.Join(managed, " "), "calls.long") {
		t.Errorf("not managed: %v", managed)
	}
	none := []string{}
	st.LongCalls = &none
	if c, managed := tr.conditions(now.Add(time.Hour), st, nil, nil); ids(c) != "" || !strings.Contains(strings.Join(managed, " "), "calls.long") {
		t.Errorf("%s %v", ids(c), managed)
	}
	// not known: the alarm stays as it was
	st.LongCalls = nil
	if _, managed := tr.conditions(now.Add(2*time.Hour), st, nil, nil); strings.Contains(strings.Join(managed, " "), "calls.long") {
		t.Errorf("managed though not known: %v", managed)
	}
	var many []string
	for i := 0; i < 100; i++ {
		many = append(many, strings.Repeat("x", 100))
	}
	st.LongCalls = &many
	if c, _ := tr.conditions(now, st, nil, nil); len(c) != 1 || len(c[0].Detail) > 512 {
		t.Errorf("the detail is not bounded: %+v", c)
	}
}

// An emergency call let in over a trunk's limit of calls is an alarm for a while.
func TestAnEmergencyCallOverTheLimitIsAnAlarmForAWhile(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	st.Counters = map[string]int64{"cac_exceeded_emergency": 1}
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "" {
		t.Fatalf("the baseline: %s", ids(c))
	}
	st.Counters = map[string]int64{"cac_exceeded_emergency": 3}
	c, _ := tr.conditions(now.Add(30*time.Second), st, nil, nil)
	if ids(c) != "calls.emergency.overlimit" || !strings.Contains(c[0].Detail, "cac_exceeded_emergency") {
		t.Fatalf("%s %+v", ids(c), c)
	}
	// a restart of the management service keeps it
	var again sigTracker
	again.seed(now, []alarm.Alarm{{ID: "calls.emergency.overlimit", Detail: c[0].Detail}})
	if c, _ := again.conditions(now, st, nil, nil); ids(c) != "calls.emergency.overlimit" {
		t.Errorf("after a restart: %s", ids(c))
	}
	if c, _ := tr.conditions(now.Add(emergencyHold+time.Minute), st, nil, nil); ids(c) != "" {
		t.Errorf("after the hold: %s", ids(c))
	}
}
