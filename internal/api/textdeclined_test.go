// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

// A call that was carried without its text is an alarm: it needs a rise of the counter, is held after the last one, and survives a restart of this service.
func TestAudioCarriedWithoutItsTextIsAnAlarm(t *testing.T) {
	var tr sigTracker
	at := func(d time.Duration, n int64) []alarm.Condition {
		c, _ := tr.conditions(t0.Add(d), lostUp(nil, map[string]int64{"text_declined": n}), nil, nil)
		return c
	}
	if c := at(0, 4); ids(c) != "" {
		t.Fatalf("the baseline raised %s", ids(c))
	}
	if c := at(30*time.Second, 4); ids(c) != "" {
		t.Fatalf("no rise, yet %s", ids(c))
	}
	c := at(time.Minute, 5)
	got, ok := condOf(c, "msrp.text.declined")
	if !ok || ids(c) != "msrp.text.declined" || !strings.Contains(got.Detail, "since 12:01:00Z") {
		t.Fatalf("%s %q", ids(c), got.Detail)
	}
	if c := at(10*time.Minute, 5); ids(c) != "msrp.text.declined" {
		t.Errorf("not held: %q", ids(c))
	}
	if c := at(12*time.Minute, 5); ids(c) != "" {
		t.Errorf("held too long: %q", ids(c))
	}
	var again sigTracker
	again.seed(t0, []alarm.Alarm{{ID: "msrp.text.declined", Detail: got.Detail}})
	c, managed := again.conditions(t0.Add(time.Minute), lostUp(nil, map[string]int64{"text_declined": 0}), nil, nil)
	if _, ok := condOf(c, "msrp.text.declined"); !ok || !strings.Contains(" "+strings.Join(managed, " ")+" ", " msrp.text.declined ") {
		t.Errorf("after a restart: %s", ids(c))
	}
}
