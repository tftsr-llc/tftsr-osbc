// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"strings"
	"testing"
	"time"
)

func TestTheStateToReplicateHoldsTheAcknowledgementsAndTheNextNumber(t *testing.T) {
	e, _, _ := newEngine(t)
	_ = e.Raise("license.grace", "", "x")
	_ = e.Raise("audit.rotation.failing", "", "y")
	if err := e.Ack(1, "ann"); err != nil {
		t.Fatal(err)
	}
	r := e.Replica()
	if len(r.Acks) != 1 || r.Acks[0].ID != "license.grace" || r.Acks[0].By != "ann" || r.Acks[0].At.IsZero() {
		t.Fatalf("acks %+v", r.Acks)
	}
	if r.Next < 3 {
		t.Fatalf("next %d", r.Next)
	}
}

func TestAnAdoptedAcknowledgementMarksTheAlarmThatIsActiveAndTheOneRaisedLater(t *testing.T) {
	e, clk, _ := newEngine(t)
	e.SetHeldGate(func() bool { return true })
	_ = e.Raise("license.grace", "", "x")
	at := clk.t.Add(-time.Hour)
	err := e.Adopt(ReplicaState{Next: 50, Acks: []AckNote{
		{ID: "license.grace", By: "ann", At: at},
		{ID: "audit.rotation.failing", By: "bob", At: at},
	}})
	if err != nil {
		t.Fatal(err)
	}
	a := e.Active()[0]
	if !a.Acked || a.AckedBy != "ann" || a.AckedAt == nil || !a.AckedAt.Equal(at) {
		t.Fatalf("not acknowledged: %+v", a)
	}
	_ = e.Raise("audit.rotation.failing", "", "z") // the standby sees the condition after it was acknowledged on the active node
	for _, x := range e.Active() {
		if x.ID == "audit.rotation.failing" && (!x.Acked || x.AckedBy != "bob") {
			t.Fatalf("a later alarm is not acknowledged: %+v", x)
		}
	}
}

func TestAdoptingRaisesTheNextNumberAndNeverLowersIt(t *testing.T) {
	e, _, _ := newEngine(t)
	if err := e.Adopt(ReplicaState{Next: 5000}); err != nil {
		t.Fatal(err)
	}
	_ = e.Raise("license.grace", "", "x")
	if got := e.Active()[0].Seq; got < 5000 {
		t.Fatalf("seq %d is below the active node's next", got)
	}
	if err := e.Adopt(ReplicaState{Next: 3}); err != nil {
		t.Fatal(err)
	}
	_ = e.Raise("audit.rotation.failing", "", "x")
	for _, a := range e.Active() {
		if a.Seq < 5000 {
			t.Fatalf("the number went down: %d", a.Seq)
		}
	}
}

func TestAnAdoptedStateReplacesWhatWasHeldAndAcknowledgementsGoWhenTheActiveNodeDropsThem(t *testing.T) {
	e, clk, _ := newEngine(t)
	at := clk.t
	_ = e.Adopt(ReplicaState{Next: 9, Acks: []AckNote{{ID: "license.grace", By: "ann", At: at}}})
	_ = e.Adopt(ReplicaState{Next: 9})
	_ = e.Raise("license.grace", "", "x")
	if e.Active()[0].Acked {
		t.Fatal("an acknowledgement the active node no longer holds was kept")
	}
}

func TestAnAdoptedStateIsCheckedAndRefusedWhole(t *testing.T) {
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	bad := map[string]ReplicaState{
		"unknown id":    {Next: 9, Acks: []AckNote{{ID: "nope", By: "a", At: at}}},
		"bad key":       {Next: 9, Acks: []AckNote{{ID: "license.grace", Key: "a b", By: "a", At: at}}},
		"empty by":      {Next: 9, Acks: []AckNote{{ID: "license.grace", By: " ", At: at}}},
		"long by":       {Next: 9, Acks: []AckNote{{ID: "license.grace", By: strings.Repeat("a", 300), At: at}}},
		"too many":      {Next: 9, Acks: make([]AckNote, MaxActive+1)},
		"next too far":  {Next: 1 << 62},
		"zero time":     {Next: 9, Acks: []AckNote{{ID: "license.grace", By: "a"}}},
		"duplicate":     {Next: 9, Acks: []AckNote{{ID: "license.grace", By: "a", At: at}, {ID: "license.grace", By: "b", At: at}}},
		"control chars": {Next: 9, Acks: []AckNote{{ID: "license.grace", By: "a\nb", At: at}}},
	}
	for name, r := range bad {
		e, _, _ := newEngine(t)
		_ = e.Raise("license.grace", "", "x")
		if err := e.Adopt(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if e.Active()[0].Acked {
			t.Errorf("%s: changed the state", name)
		}
	}
}

func TestTheAdoptedNumberSurvivesARestart(t *testing.T) {
	e, clk, dir := newEngine(t)
	if err := e.Adopt(ReplicaState{Next: 7000}); err != nil {
		t.Fatal(err)
	}
	e2, err := New(dir+"/alarms.json", clk.now)
	if err != nil {
		t.Fatal(err)
	}
	_ = e2.Raise("license.grace", "", "x")
	if e2.Active()[0].Seq < 7000 {
		t.Fatalf("seq %d", e2.Active()[0].Seq)
	}
}

func TestHeldAcknowledgementsAreNotUsedOnceTheNodeIsNotTheStandby(t *testing.T) {
	e, clk, _ := newEngine(t)
	standby := true
	e.SetHeldGate(func() bool { return standby })
	_ = e.Adopt(ReplicaState{Next: 9, Acks: []AckNote{{ID: "license.grace", By: "ann", At: clk.t}}})
	standby = false // promoted
	_ = e.Raise("license.grace", "", "x")
	if e.Active()[0].Acked {
		t.Fatal("an acknowledgement of the old active node muted an alarm on the new one")
	}
}

func TestHeldAcknowledgementsAreNotUsedWithNoGateOrWhenOld(t *testing.T) {
	e, clk, _ := newEngine(t)
	_ = e.Adopt(ReplicaState{Next: 9, Acks: []AckNote{{ID: "license.grace", By: "ann", At: clk.t}}})
	_ = e.Raise("license.grace", "", "x")
	if e.Active()[0].Acked {
		t.Fatal("used with no gate")
	}
	e2, clk2, _ := newEngine(t)
	e2.SetHeldGate(func() bool { return true })
	_ = e2.Adopt(ReplicaState{Next: 9, Acks: []AckNote{{ID: "license.grace", By: "ann", At: clk2.t}}})
	clk2.t = clk2.t.Add(HeldFor + time.Second)
	_ = e2.Raise("license.grace", "", "x")
	if e2.Active()[0].Acked {
		t.Fatal("an old state was used")
	}
}

func TestTheNextNumberHasAnAbsoluteCeiling(t *testing.T) {
	e, _, _ := newEngine(t)
	if err := e.Adopt(ReplicaState{Next: maxNext + 1}); err == nil {
		t.Fatal("a number above the ceiling was taken")
	}
	if err := e.Adopt(ReplicaState{Next: ^uint64(0)}); err == nil {
		t.Fatal("the largest number was taken")
	}
}
