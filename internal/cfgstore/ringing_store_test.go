// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// ringingApplier refuses while a 911 call rings, as the helper does; a change made with the phrase is applied all the same.
type ringingApplier struct {
	fakeApplier
	ringing, cut int
}

func (r *ringingApplier) Apply(c config.Config) error {
	if r.ringing > 0 {
		return &keepcalls.RingingError{Calls: r.ringing}
	}
	return r.fakeApplier.Apply(c)
}

func (r *ringingApplier) ApplyCutting(c config.Config) error {
	r.cut++
	return r.fakeApplier.Apply(c)
}

func ringingStore(t *testing.T) (*Store, *ringingApplier, *clock, *[]Event) {
	t.Helper()
	s, _, c, _ := newStore(t)
	a := &ringingApplier{}
	s.applier = a
	events := &[]Event{}
	s.SetNotify(func(e Event) { *events = append(*events, e) })
	return s, a, c, events
}

func isRinging(err error) bool {
	var r *keepcalls.RingingError
	return errors.As(err, &r)
}

func TestACommitAndARollbackAreRefusedWhileA911CallRings(t *testing.T) {
	s, a, _, _ := ringingStore(t)
	mustCommit(t, s, 5060)
	mustCommit(t, s, 5070)
	rev := mustCandidate(t, s, 5080)
	a.ringing = 1
	v, err := s.Commit("alice", rev, 0)
	if !isRinging(err) || !errors.Is(err, ErrApply) || v.N != 0 {
		t.Fatalf("%+v %v", v, err)
	}
	if _, err := s.Rollback("alice", 1); !isRinging(err) {
		t.Fatalf("a rollback: %v", err)
	}
	if run, _ := s.Running(); run.Trunks[0].Port != 5070 || !s.Settled() {
		t.Fatalf("something changed: %d, settled %v", run.Trunks[0].Port, s.Settled())
	}
	if _, _, ok := s.Candidate(); !ok {
		t.Fatal("the candidate is gone")
	}
	// with the phrase
	if _, err := s.Commit("alice", rev, 0, CutRinging()); err != nil || a.cut != 1 {
		t.Fatalf("forced commit: %v, %d", err, a.cut)
	}
	if _, err := s.Rollback("alice", 1, CutRinging()); err != nil || a.cut != 2 {
		t.Fatalf("forced rollback: %v, %d", err, a.cut)
	}
	if run, _ := s.Running(); run.Trunks[0].Port != 5060 {
		t.Fatalf("%d", run.Trunks[0].Port)
	}
}

// Nobody is there to ask when a commit goes back by itself: it waits for as long as 911 calls ring, says so, and is not given up.
func TestTheRevertWaitsForARinging911Call(t *testing.T) {
	s, a, c, events := ringingStore(t)
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	if _, err := s.Commit("alice", rev, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	a.ringing = 2
	c.advance(31 * time.Second)
	for range MaxRevertTries + 2 {
		if s.Tick() {
			t.Fatal("reverted under a ringing call")
		}
		c.advance(RevertRetry + time.Second)
	}
	if _, ok := s.Pending(); !ok {
		t.Fatal("the revert was given up")
	}
	why, waits := s.RevertWaiting()
	if !waits || !strings.Contains(why, "911") || s.RevertError() == nil {
		t.Fatalf("not said: %q %v", why, s.RevertError())
	}
	if len(*events) != 1 || (*events)[0].Kind != "revert.waits" {
		t.Fatalf("said once: %+v", *events)
	}
	a.ringing = 0
	if !s.Tick() {
		t.Fatal("not reverted once the call is over")
	}
	if _, waits := s.RevertWaiting(); waits || s.RevertError() != nil {
		t.Error("it still says that it waits")
	}
	if run, _ := s.Running(); run.Trunks[0].Port != 5060 || a.cut != 0 {
		t.Errorf("%d, cut %d", run.Trunks[0].Port, a.cut)
	}
}

// A person can keep the commit while its revert waits.
func TestACommitCanBeConfirmedWhileItsRevertWaits(t *testing.T) {
	s, a, c, _ := ringingStore(t)
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	if _, err := s.Commit("alice", rev, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	a.ringing = 1
	c.advance(31 * time.Second)
	s.Tick()
	if err := s.Confirm("alice"); err != nil {
		t.Fatal(err)
	}
	if _, waits := s.RevertWaiting(); waits {
		t.Error("it still says that it waits")
	}
}

// A change that an earlier run did not finish is put right the same way: not under a ringing call, and not given up for one.
func TestAnUnfinishedChangeWaitsForARinging911Call(t *testing.T) {
	s, a, c, events := ringingStore(t)
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	s.crashAfterApply = true
	_, _ = s.Commit("alice", rev, 0)
	s.crashAfterApply = false
	a.ringing = 1
	for range MaxRevertTries + 2 {
		s.Tick()
		c.advance(RevertRetry + time.Second)
	}
	if s.Settled() || len(*events) != 1 || (*events)[0].Kind != "revert.waits" {
		t.Fatalf("settled %v, %+v", s.Settled(), *events)
	}
	a.ringing = 0
	if !s.Tick() || !s.Settled() {
		t.Fatal("not put right once the call is over")
	}
}

// Taking a commit back at once, from the console of the SBC, asks the same, and a person can go over it.
func TestRevertNowWaitsForARinging911CallUnlessToldToCut(t *testing.T) {
	s, a, _, _ := ringingStore(t)
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	if _, err := s.Commit("alice", rev, time.Minute); err != nil {
		t.Fatal(err)
	}
	a.ringing = 1
	if err := s.RevertNow(); err == nil || !strings.Contains(err.Error(), "911") {
		t.Fatalf("%v", err)
	}
	if err := s.RevertNow(CutRinging()); err != nil || a.cut != 1 {
		t.Fatalf("%v, %d", err, a.cut)
	}
	if run, _ := s.Running(); run.Trunks[0].Port != 5060 {
		t.Errorf("%d", run.Trunks[0].Port)
	}
}
