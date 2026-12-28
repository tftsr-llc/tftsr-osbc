// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"testing"
	"time"
)

// Every way in which calls that were up are not brought back says why and how many, which is what the alarm is made of.
func TestCallsThatAreNotRestoredAreSaid(t *testing.T) {
	t.Run("the service keeps ending", func(t *testing.T) {
		f := newFixture(t)
		var r Result
		for range endsLimit + 1 {
			f.save(0)
			var err error
			if r, err = f.Restore(t.Context(), plan, false); err != nil {
				t.Fatal(err)
			}
			if r.Problem != "" {
				break
			}
			if err := f.Confirm(f.Started()); err != nil {
				t.Fatal(err)
			}
			f.now = f.now.Add(10 * time.Second)
		}
		if r.Problem == "" || r.LeftOut != 2 || r.Calls != 0 {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("the service does not start with them", func(t *testing.T) {
		f := newFixture(t)
		f.save(0)
		var r Result
		for range tries + 1 {
			var err error
			if r, err = f.Restore(t.Context(), plan, false); err != nil {
				t.Fatal(err)
			}
			f.now = f.now.Add(time.Second)
		}
		if r.Problem == "" || r.LeftOut != 2 || r.Calls != 0 {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("the save is too old", func(t *testing.T) {
		f := newFixture(t)
		f.save(MaxAge + time.Second)
		r, err := f.Restore(t.Context(), plan, false)
		if err != nil || r.Problem == "" || r.LeftOut != 2 {
			t.Fatalf("%+v %v", r, err)
		}
	})
	t.Run("killed, and the copy is too old", func(t *testing.T) {
		f := newFixture(t)
		f.put("copy", copied, MaxAge+time.Second)
		r, err := f.Restore(t.Context(), plan, false)
		if err != nil || r.Problem == "" || r.LeftOut != 1 {
			t.Fatalf("%+v %v", r, err)
		}
	})
}

// The next start of a service that keeps ending has nothing to lose any more. What the start before it lost is not forgotten with that: the alarm is made of what
// is said last.
func TestALossIsNotForgottenByTheNextStart(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	lost := Result{Time: now, LeftOut: 2, Problem: "the signalling service has ended 3 times within 2 minutes"}
	next := Result{Time: now.Add(time.Minute)}
	next.Carry(lost)
	if e := next.Earlier; e == nil || e.LeftOut != 2 || e.Problem != lost.Problem || !e.Time.Equal(now) || next.Problem != "" || next.LeftOut != 0 {
		t.Fatalf("%+v %+v", next, next.Earlier)
	}
	// and by the one after
	third := Result{Time: now.Add(2 * time.Minute)}
	third.Carry(next)
	if e := third.Earlier; e == nil || e.LeftOut != 2 || !e.Time.Equal(now) {
		t.Fatalf("%+v", e)
	}
	// two losses are counted together, from the later one
	more := Result{Time: now.Add(3 * time.Minute), LeftOut: 1, Problem: "the copy of the calls is not whole", Unknown: true}
	more.Carry(third)
	fourth := Result{Time: now.Add(4 * time.Minute)}
	fourth.Carry(more)
	if e := fourth.Earlier; e == nil || e.LeftOut != 3 || !e.Unknown || e.Problem != more.Problem || !e.Time.Equal(more.Time) {
		t.Fatalf("%+v", e)
	}
	// it is not carried for ever
	late := Result{Time: now.Add(LossHold + 5*time.Minute)}
	late.Carry(fourth)
	if late.Earlier != nil {
		t.Errorf("%+v", late.Earlier)
	}
}
