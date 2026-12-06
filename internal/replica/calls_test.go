// SPDX-License-Identifier: AGPL-3.0-only

package replica

import (
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

var t0 = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func ids(c []alarm.Condition) string {
	var s []string
	for _, x := range c {
		s = append(s, x.ID)
	}
	return strings.Join(s, ",")
}

// step is one look of the watcher: the role, this node's published count of dialogs and when it was published.
func step(w *CallWatch, now time.Time, role string, own int) {
	w.Step(now, role, own, now.Add(-10*time.Second), true)
}

func TestAStandbyThatHoldsFewerCallsThanTheActiveNodeForAMinuteIsBehind(t *testing.T) {
	w := &CallWatch{}
	_ = w.Told(t0, 100)
	step(w, t0, "standby", 60)
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("at once: %q", got)
	}
	_ = w.Told(t0.Add(30*time.Second), 100)
	step(w, t0.Add(30*time.Second), "standby", 60)
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("after half a minute: %q", got)
	}
	_ = w.Told(t0.Add(70*time.Second), 100)
	step(w, t0.Add(70*time.Second), "standby", 60)
	if got := ids(w.Conditions()); got != CallsBehindID {
		t.Fatalf("after a minute: %q", got)
	}
	if d := w.Conditions()[0].Detail; !strings.Contains(d, "60") || !strings.Contains(d, "100") {
		t.Errorf("the detail does not say the numbers: %q", d)
	}
	_ = w.Told(t0.Add(80*time.Second), 100)
	step(w, t0.Add(80*time.Second), "standby", 99)
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("caught up: %q", got)
	}
}

func TestASmallGapIsNoGap(t *testing.T) {
	for _, c := range []struct{ told, own int }{{0, 0}, {1, 0}, {2, 0}, {3, 1}, {100, 95}, {200, 190}} {
		w := &CallWatch{}
		for i := 0; i < 12; i++ {
			now := t0.Add(time.Duration(i) * 10 * time.Second)
			_ = w.Told(now, c.told)
			step(w, now, "standby", c.own)
		}
		if got := ids(w.Conditions()); got != "" {
			t.Errorf("told %d own %d: %q", c.told, c.own, got)
		}
	}
}

func TestACountThatIsNotKnownRaisesNothing(t *testing.T) {
	w := &CallWatch{}
	_ = w.Told(t0, 100)
	for i := 0; i < 12; i++ { // this node's own count is not known (the helper's status is stale or has none)
		w.Step(t0.Add(time.Duration(i)*10*time.Second), "standby", 0, time.Time{}, false)
	}
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("an unknown own count: %q", got)
	}
	w = &CallWatch{}
	_ = w.Told(t0, 100) // what the active node said is two minutes old and no newer
	for i := 0; i < 20; i++ {
		step(w, t0.Add(time.Duration(i)*10*time.Second+3*time.Minute), "standby", 0)
	}
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("an old word of the active node: %q", got)
	}
}

func TestTheGapStartsOverWhenItClosesOnce(t *testing.T) {
	w := &CallWatch{}
	for i := 0; i < 5; i++ {
		now := t0.Add(time.Duration(i) * 10 * time.Second)
		_ = w.Told(now, 100)
		step(w, now, "standby", 50)
	}
	now := t0.Add(50 * time.Second)
	_ = w.Told(now, 100)
	step(w, now, "standby", 100) // closed
	for i := 6; i < 11; i++ {
		now := t0.Add(time.Duration(i) * 10 * time.Second)
		_ = w.Told(now, 100)
		step(w, now, "standby", 50) // open again, but for less than a minute
	}
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("a gap that was closed in between counts from its start: %q", got)
	}
}

// After a failover the node that took over says how many of the calls of the old active node it holds: told before, held now.
func TestANodeThatTakesOverWithFewerCallsThanTheOldActiveNodeHadSaysSo(t *testing.T) {
	w := &CallWatch{}
	_ = w.Told(t0, 100)
	step(w, t0, "standby", 100)
	at := t0.Add(20 * time.Second) // the old active node is gone
	step(w, at, "active", 70)
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("judged at once, before the count could be taken afresh: %q", got)
	}
	step(w, at.Add(20*time.Second), "active", 70)
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("judged on a count published before the take-over: %q", got)
	}
	w.Step(at.Add(50*time.Second), "active", 70, at.Add(-5*time.Second), true) // a count the helper published before the take-over is the standby's
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("judged on a count that is older than the take-over: %q", got)
	}
	w.Step(at.Add(50*time.Second), "active", 70, at.Add(45*time.Second), true)
	if got := ids(w.Conditions()); got != CallsLostID {
		t.Fatalf("after the take-over: %q", got)
	}
	if d := w.Conditions()[0].Detail; !strings.Contains(d, "70") || !strings.Contains(d, "100") || !strings.Contains(d, "30") {
		t.Errorf("the detail does not say the numbers: %q", d)
	}
	w.Step(at.Add(50*time.Second+CallsLostFor-time.Second), "active", 70, at.Add(50*time.Second), true)
	if got := ids(w.Conditions()); got != CallsLostID {
		t.Fatalf("it ends too soon: %q", got)
	}
	w.Step(at.Add(50*time.Second+CallsLostFor+time.Second), "active", 70, at.Add(50*time.Second), true)
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("it does not end: %q", got)
	}
}

func TestANodeThatTakesOverWithAllTheCallsSaysNothing(t *testing.T) {
	w := &CallWatch{}
	_ = w.Told(t0, 100)
	step(w, t0, "standby", 99)
	at := t0.Add(20 * time.Second)
	step(w, at, "active", 98)
	w.Step(at.Add(50*time.Second), "active", 98, at.Add(45*time.Second), true)
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("%q", got)
	}
}

func TestANodeThatStartsActiveJudgesNothing(t *testing.T) {
	w := &CallWatch{}
	step(w, t0, "active", 0)
	w.Step(t0.Add(time.Minute), "active", 0, t0.Add(55*time.Second), true)
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("a node that was never the standby has no word of an active node: %q", got)
	}
}

func TestAWordOfTheActiveNodeThatIsOldWhenThePeerFailsIsNotJudged(t *testing.T) {
	w := &CallWatch{}
	_ = w.Told(t0, 100)
	at := t0.Add(5 * time.Minute) // the active node had not spoken for five minutes
	step(w, at, "standby", 0)
	step(w, at.Add(time.Second), "active", 0)
	w.Step(at.Add(time.Minute), "active", 0, at.Add(50*time.Second), true)
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("%q", got)
	}
}

func TestAnUnknownRoleLeavesTheStateAsItIs(t *testing.T) {
	w := &CallWatch{}
	_ = w.Told(t0, 100)
	for i := 0; i < 8; i++ {
		now := t0.Add(time.Duration(i) * 10 * time.Second)
		_ = w.Told(now, 100)
		step(w, now, "standby", 10)
	}
	if ids(w.Conditions()) != CallsBehindID {
		t.Fatal("no alarm to start with")
	}
	w.Step(t0.Add(time.Minute+30*time.Second), "", 10, t0.Add(80*time.Second), true)
	if got := ids(w.Conditions()); got != CallsBehindID {
		t.Fatalf("an unknown role ended the alarm: %q", got)
	}
}

func TestAnActiveNodeHasNoBehindAlarmAndAStandbyNoLostOne(t *testing.T) {
	w := &CallWatch{}
	_ = w.Told(t0, 100)
	step(w, t0, "standby", 100)
	step(w, t0.Add(10*time.Second), "active", 10)
	w.Step(t0.Add(time.Minute), "active", 10, t0.Add(55*time.Second), true)
	if ids(w.Conditions()) != CallsLostID {
		t.Fatal("lost expected")
	}
	step(w, t0.Add(70*time.Second), "standby", 10) // handed back: the old record is gone
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("a node that is the standby again keeps a lost alarm: %q", got)
	}
}

func TestAnAbsurdCountIsRefused(t *testing.T) {
	w := &CallWatch{}
	if w.Told(t0, -1) == nil || w.Told(t0, MaxCalls+1) == nil {
		t.Fatal("a negative count or one beyond what a node can hold was taken")
	}
	if w.Told(t0, MaxCalls) != nil {
		t.Fatal("the largest count was refused")
	}
}

// A check of a take-over that could not be made (the helper's count does not come) is not made hours later, on a count of another time.
func TestATakeOverThatCouldNotBeJudgedIsNotJudgedLater(t *testing.T) {
	w := &CallWatch{}
	_ = w.Told(t0, 100)
	step(w, t0, "standby", 100)
	at := t0.Add(10 * time.Second)
	step(w, at, "active", 100)
	late := at.Add(3 * time.Hour)
	w.Step(late, "active", 10, late.Add(-5*time.Second), true)
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("judged hours later: %q", got)
	}
}

// What is held while the role is not known is held for a while only, and the end of an alarm that has a time does not wait for the role.
func TestAnUnknownRoleDoesNotHoldAnAlarmForEver(t *testing.T) {
	w := &CallWatch{}
	for i := 0; i < 8; i++ {
		now := t0.Add(time.Duration(i) * 10 * time.Second)
		_ = w.Told(now, 100)
		step(w, now, "standby", 10)
	}
	if ids(w.Conditions()) != CallsBehindID {
		t.Fatal("no alarm to start with")
	}
	w.Step(t0.Add(70*time.Second+ToldMaxAge+time.Second), "", 10, t0.Add(80*time.Second), true)
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("an alarm on a count that went old stays: %q", got)
	}
	l := &CallWatch{}
	_ = l.Told(t0, 100)
	step(l, t0, "standby", 100)
	step(l, t0.Add(10*time.Second), "active", 10)
	l.Step(t0.Add(time.Minute), "active", 10, t0.Add(55*time.Second), true)
	if ids(l.Conditions()) != CallsLostID {
		t.Fatal("no lost alarm to start with")
	}
	l.Step(t0.Add(time.Minute+CallsLostFor+time.Second), "", 10, t0.Add(time.Minute), true)
	if got := ids(l.Conditions()); got != "" {
		t.Fatalf("the lost alarm outlived its time: %q", got)
	}
}

// A word of an active node that was used for a take-over is not used for another one.
func TestAWordOfTheActiveNodeIsUsedForOneTakeOverOnly(t *testing.T) {
	w := &CallWatch{}
	_ = w.Told(t0, 100)
	step(w, t0, "standby", 100)
	step(w, t0.Add(10*time.Second), "active", 100)
	step(w, t0.Add(20*time.Second), "standby", 100) // handed back at once, and the other node said nothing since
	step(w, t0.Add(30*time.Second), "active", 100)
	w.Step(t0.Add(time.Minute), "active", 5, t0.Add(55*time.Second), true)
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("an old word was used twice: %q", got)
	}
}

func TestACountBeyondWhatTheHelperCanListIsRefused(t *testing.T) {
	w := &CallWatch{}
	if w.Told(t0, 200_001) == nil {
		t.Fatal("taken")
	}
}

func TestAnUnknownRoleDoesNotKeepAGapThatHasClosedOrAnOwnCountThatWentOld(t *testing.T) {
	for name, own := range map[string]func(w *CallWatch, now time.Time){
		"closed":   func(w *CallWatch, now time.Time) { w.Step(now, "", 99, now, true) },
		"gone old": func(w *CallWatch, now time.Time) { w.Step(now, "", 10, now.Add(-10*time.Minute), true) },
	} {
		w := &CallWatch{}
		for i := 0; i < 8; i++ {
			now := t0.Add(time.Duration(i) * 10 * time.Second)
			_ = w.Told(now, 100)
			step(w, now, "standby", 10)
		}
		if ids(w.Conditions()) != CallsBehindID {
			t.Fatalf("%s: no alarm to start with", name)
		}
		now := t0.Add(80 * time.Second)
		_ = w.Told(now, 100)
		own(w, now)
		if got := ids(w.Conditions()); got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestAGapThatWasSeenBeforeAnUnknownStretchDoesNotCountTowardsTheMinute(t *testing.T) {
	w := &CallWatch{}
	_ = w.Told(t0, 100)
	step(w, t0, "standby", 10) // a gap begins
	w.Step(t0.Add(30*time.Second), "", 10, t0.Add(25*time.Second), true)
	_ = w.Told(t0.Add(70*time.Second), 100)
	step(w, t0.Add(70*time.Second), "standby", 10) // seventy seconds after it began, but forty of them were not seen
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("%q", got)
	}
}

func TestACountPublishedAtTheMomentOfTheTakeOverIsNotTheCountAfterIt(t *testing.T) {
	w := &CallWatch{}
	_ = w.Told(t0, 100)
	step(w, t0, "standby", 100)
	at := t0.Add(10 * time.Second)
	step(w, at, "active", 100)
	w.Step(at.Add(50*time.Second), "active", 10, at.Add(time.Millisecond), true)
	if got := ids(w.Conditions()); got != "" {
		t.Fatalf("judged on a count the helper published as the services were changing role: %q", got)
	}
	w.Step(at.Add(60*time.Second), "active", 10, at.Add(CallsSettle), true)
	if got := ids(w.Conditions()); got != CallsLostID {
		t.Fatalf("not judged on a count taken after the services settled: %q", got)
	}
}
