// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// A change that an earlier run did not finish can be put right under a ringing call by the person who types the phrase: nothing else ends the wait.
func TestAnUnfinishedChangeCanBePutRightWithThePhrase(t *testing.T) {
	s, a, _, _ := ringingStore(t)
	mustCommit(t, s, 5060)
	s.st.Intent = &Intent{Kind: "commit", Actor: "alice"}
	a.ringing = 1
	err := s.RevertNow()
	if !isRinging(err) || s.st.Intent == nil {
		t.Fatalf("without the phrase: %v", err)
	}
	if err := s.RevertNow(CutRinging()); err != nil || s.st.Intent != nil || a.cut != 1 {
		t.Fatalf("with it: %v, cut %d", err, a.cut)
	}
	if _, waits := s.RevertWaiting(); waits || !s.Settled() {
		t.Error("not settled")
	}
}

// slowLook holds an apply for as long as the look for a ringing call takes.
type slowLook struct {
	mu               sync.Mutex
	gate             chan struct{}
	looking          chan struct{}
	ringingApplierOf *ringingApplier
}

func (a *slowLook) Apply(c config.Config) error {
	a.mu.Lock()
	gate := a.gate
	a.mu.Unlock()
	if gate != nil {
		a.looking <- struct{}{}
		<-gate
		return &keepcalls.RingingError{Calls: 1}
	}
	return a.ringingApplierOf.Apply(c)
}

// The alarm of a way back that waits says to confirm the commit: that must work also while a try is looking for the call.
func TestConfirmWorksWhileATryOfTheWaitingRevertRuns(t *testing.T) {
	s, a, c, _ := ringingStore(t)
	look := &slowLook{ringingApplierOf: a, looking: make(chan struct{}, 1)}
	s.applier = look
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	if _, err := s.Commit("alice", rev, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	a.ringing = 1
	c.advance(31 * time.Second)
	s.Tick() // waits from here on
	gate := make(chan struct{})
	look.mu.Lock()
	look.gate = gate
	look.mu.Unlock()
	c.advance(RevertRetry + time.Second)
	ticked := make(chan bool)
	go func() { ticked <- s.Tick() }()
	<-look.looking
	said := make(chan error)
	go func() { said <- s.Confirm("alice") }()
	select {
	case err := <-said:
		close(gate)
		<-ticked
		t.Fatalf("answered while the try runs: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(gate)
	if <-ticked {
		t.Error("reverted")
	}
	if err := <-said; err != nil {
		t.Fatal(err)
	}
	if _, pending := s.Pending(); pending {
		t.Error("still waits")
	}
}

// A try that takes longer than a confirmation can be held: it answers busy before the web server gives up, and the next try gives way, so that it can be given again.
func TestAConfirmationThatFindsATryTooLongCanBeGivenAgain(t *testing.T) {
	old := confirmWait
	confirmWait = 50 * time.Millisecond
	t.Cleanup(func() { confirmWait = old })
	s, a, c, _ := ringingStore(t)
	look := &slowLook{ringingApplierOf: a, looking: make(chan struct{}, 1)}
	s.applier = look
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	if _, err := s.Commit("alice", rev, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	a.ringing = 1
	c.advance(31 * time.Second)
	s.Tick()
	gate := make(chan struct{})
	look.mu.Lock()
	look.gate = gate
	look.mu.Unlock()
	c.advance(RevertRetry + time.Second)
	ticked := make(chan bool)
	go func() { ticked <- s.Tick() }()
	<-look.looking
	err := s.Confirm("alice")
	close(gate)
	<-ticked
	if !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	look.mu.Lock()
	look.gate = nil
	look.mu.Unlock()
	a.ringing = 0 // the call is answered: the next try would take the change back
	c.advance(RevertRetry + time.Second)
	if s.Tick() {
		t.Fatal("the way back did not give way to the confirmation that was asked for")
	}
	if err := s.Confirm("alice"); err != nil {
		t.Fatal(err)
	}
}

// A confirmation has one time for all it waits for: with a network to confirm, the wait for the try in hand leaves the helper its share.
func TestTheWaitOfAConfirmationLeavesTheHelperItsTime(t *testing.T) {
	old, oldHost := confirmWait, confirmHostTime
	confirmWait, confirmHostTime = 2*time.Second, 1900*time.Millisecond
	t.Cleanup(func() { confirmWait, confirmHostTime = old, oldHost })
	s, a, c, _ := ringingStore(t)
	look := &slowLook{ringingApplierOf: a, looking: make(chan struct{}, 1)}
	s.applier = look
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	if _, err := s.Commit("alice", rev, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	run := netCfg(5099)
	s.run = &run
	a.ringing = 1
	c.advance(31 * time.Second)
	s.Tick()
	gate := make(chan struct{})
	look.mu.Lock()
	look.gate = gate
	look.mu.Unlock()
	c.advance(RevertRetry + time.Second)
	ticked := make(chan bool)
	go func() { ticked <- s.Tick() }()
	<-look.looking
	began := time.Now()
	err := s.Confirm("alice")
	took := time.Since(began)
	close(gate)
	<-ticked
	if !errors.Is(err, ErrBusy) || took > time.Second {
		t.Errorf("%v after %v", err, took)
	}
	if confirmHostTime <= 0 || old <= oldHost || old >= time.Minute {
		t.Errorf("the shares: %v of %v", oldHost, old)
	}
}

// A 911 call that is found only after things were changed for the way back makes the next try wait longer each time: each such try restarts sidecars.
func TestAWaitingRevertThatChangesThingsBacksOff(t *testing.T) {
	for name, late := range map[string]bool{"found after things were changed": true, "found before": false} {
		t.Run(name, func(t *testing.T) {
			s, a, c, _ := ringingStore(t)
			mustCommit(t, s, 5060)
			rev := mustCandidate(t, s, 5099)
			if _, err := s.Commit("alice", rev, 30*time.Second); err != nil {
				t.Fatal(err)
			}
			tries := 0
			s.applier = applyFunc(func(config.Config) error { tries++; return &keepcalls.RingingError{Calls: 1, Late: late} })
			_ = a
			c.advance(31 * time.Second)
			s.Tick()
			want := []time.Duration{30, 60, 120, 240, 480, 480}
			if !late {
				want = []time.Duration{30, 30, 30}
			}
			for i, w := range want {
				before := tries
				c.advance(w*time.Second - time.Second)
				s.Tick()
				if tries != before {
					t.Fatalf("try %d came before %v s", i+2, w)
				}
				c.advance(2 * time.Second)
				s.Tick()
				if tries != before+1 {
					t.Fatalf("try %d did not come after %v s", i+2, w)
				}
			}
		})
	}
}

type applyFunc func(config.Config) error

func (f applyFunc) Apply(c config.Config) error { return f(c) }
