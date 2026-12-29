// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

func TestCallsThatARestartLostAreAnAlarm(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	tr := &sigTracker{}
	st := up()
	st.Calls = &keepcalls.Now{Time: now, Up: 2}
	look := func(at time.Time) string {
		c, managed := tr.conditions(at, st, nil, nil)
		if !slices.Contains(managed, "signalling.calls.lost") || !slices.Contains(managed, "signalling.calls.uncopied") || !slices.Contains(managed, "signalling.calls.silent") {
			t.Error("the alarms would never end")
		}
		return ids(c)
	}
	st.Restored = &keepcalls.Result{Time: now, Calls: 2}
	if got := look(now); strings.Contains(got, "signalling.calls") {
		t.Errorf("a start that kept every call: %s", got)
	}
	st.Restored = &keepcalls.Result{Time: now, Calls: 2, LeftOut: 1, Problem: "a table was damaged"}
	if got := look(now.Add(time.Minute)); !strings.Contains(got, "signalling.calls.lost") {
		t.Error(got)
	}
	if got := look(now.Add(61 * time.Minute)); strings.Contains(got, "signalling.calls.lost") {
		t.Errorf("it never ends: %s", got)
	}
	// calls that go on without audio: nothing ends them, so somebody has to be told
	st.Restored = &keepcalls.Result{Time: now, Calls: 3, Silent: 2}
	if got := look(now.Add(time.Minute)); !strings.Contains(got, "signalling.calls.silent") || strings.Contains(got, "signalling.calls.lost") {
		t.Error(got)
	}
	if got := look(now.Add(61 * time.Minute)); strings.Contains(got, "signalling.calls.silent") {
		t.Errorf("it never ends: %s", got)
	}
	// nobody makes the copy
	st.Calls = nil
	now = now.Add(62 * time.Minute)
	if got := look(now); strings.Contains(got, "uncopied") {
		t.Errorf("at once: %s", got)
	}
	if got := look(now.Add(6 * time.Minute)); !strings.Contains(got, "signalling.calls.uncopied") {
		t.Error(got)
	}
	st.Kamailio.Active = false // there is nothing to copy
	if got := look(now.Add(7 * time.Minute)); strings.Contains(got, "uncopied") {
		t.Error(got)
	}
}

// A loss of a start before the last one keeps the alarm: the service that keeps ending has started again since.
func TestALossOfAnEarlierStartIsStillAnAlarm(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	tr := &sigTracker{}
	st := up()
	st.Restored = &keepcalls.Result{Time: now.Add(time.Minute), Earlier: &keepcalls.Loss{Time: now, LeftOut: 2, Problem: "it has ended 3 times"}}
	look := func(at time.Time) (string, string) {
		c, _ := tr.conditions(at, st, nil, nil)
		for _, x := range c {
			if x.ID == "signalling.calls.lost" {
				return ids(c), x.Detail
			}
		}
		return ids(c), ""
	}
	if got, detail := look(now.Add(2 * time.Minute)); !strings.Contains(got, "signalling.calls.lost") || !strings.Contains(detail, "2 calls") || !strings.Contains(detail, "3 times") || !strings.Contains(detail, "12:00:00Z") {
		t.Error(got, detail)
	}
	if got, _ := look(now.Add(61 * time.Minute)); strings.Contains(got, "signalling.calls.lost") {
		t.Errorf("it never ends: %s", got)
	}
}
