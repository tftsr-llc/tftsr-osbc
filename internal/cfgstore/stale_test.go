// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

func isStale(err error) bool {
	var s *keepcalls.StaleError
	return errors.As(err, &s)
}

// The services were started on new files that were taken back, and were not restarted on the old ones over a ringing 911 call: the next apply restarts them,
// whatever it changes, until one restart succeeds.
func TestServicesLeftOnOtherFilesAreRestartedByTheNextApply(t *testing.T) {
	a, _ := impactHost(t)
	var ran []string
	fail := false
	a.Restart = func(context.Context) error { ran = append(ran, "kamailio"); return nil }
	a.RestartMedia = func(context.Context) error { ran = append(ran, "relay"); return nil }
	a.RestartBoth = func(context.Context) error {
		ran = append(ran, "both")
		if fail {
			fail = false // only the first start fails
			return errors.New("rtpengine did not start")
		}
		return nil
	}
	ringing := 0
	a.Ringing = func(context.Context) (int, error) { return ringing, nil }
	a.Settle = func(context.Context) (int, error) {
		if slices.Contains(ran, "both") {
			return ringing, nil
		}
		return 0, nil
	}
	a.SignallingRuns = func(context.Context) bool { return true }
	from := impactCfg()
	if err := a.Apply(from); err != nil {
		t.Fatal(err)
	}
	to := impactCfg()
	to.RTPEngine.MediaAddresses = []string{"192.0.2.11"}
	// the way back restarts them: nothing is left over
	fail, ran = true, nil
	if err := a.Apply(to); err == nil || isStale(err) {
		t.Fatalf("a way back that went through: %v %v", err, ran)
	}
	ran = nil
	if err := a.Apply(from); err != nil || len(ran) != 0 {
		t.Fatalf("%v %v", err, ran)
	}
	// a 911 call rings when the restart has failed
	fail, ran = true, nil
	a.Ringing = func(context.Context) (int, error) {
		if slices.Contains(ran, "both") {
			return 1, nil
		}
		return ringing, nil
	}
	a.Settle = a.Ringing
	if err := a.Apply(to); !isStale(err) || !slices.Equal(ran, []string{"both"}) {
		t.Fatalf("held: %v %v", err, ran)
	}
	a.Ringing = func(context.Context) (int, error) { return ringing, nil }
	a.Settle = a.Ringing
	// still ringing: the same configuration, which changes no file, waits like any restart
	ringing, ran = 1, nil
	var r *keepcalls.RingingError
	if err := a.Apply(from); !errors.As(err, &r) || len(ran) != 0 {
		t.Fatalf("over the ringing call: %v %v", err, ran)
	}
	ringing = 0
	if err := a.Apply(from); err != nil || !slices.Equal(ran, []string{"both"}) {
		t.Fatalf("both are restarted: %v %v", err, ran)
	}
	ran = nil
	if err := a.Apply(from); err != nil || len(ran) != 0 {
		t.Fatalf("once: %v %v", err, ran)
	}
}

// staleApplier stands for the helper: an apply that fails with its error, then ones that go through.
type staleApplier struct {
	err   error
	calls int
}

func (a *staleApplier) Apply(config.Config) error { a.calls++; return a.err }

// The store keeps what the helper said about the services, also over a restart of the management service, and applies again until it is gone.
func TestTheStoreRestartsServicesThatWereLeftOnOtherFiles(t *testing.T) {
	s, _, c, dir := newStore(t)
	a := &staleApplier{}
	s.applier = a
	var events []string
	s.SetNotify(func(e Event) { events = append(events, e.Kind) })
	mustCommit(t, s, 5060)
	a.err = &keepcalls.StaleError{Err: errors.New("rtpengine did not start")}
	rev := mustCandidate(t, s, 5099)
	if _, err := s.Commit("alice", rev, 0); err == nil || !s.Stale() {
		t.Fatalf("%v, stale %v", err, s.Stale())
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	s.now = c.now
	s.SetNotify(func(e Event) { events = append(events, e.Kind) })
	if !s.Stale() {
		t.Fatal("forgotten")
	}
	a.err, a.calls = &keepcalls.RingingError{Calls: 1}, 0
	if s.Tick() || !s.Stale() || a.calls != 1 {
		t.Fatalf("while the call rings: %v %d", s.Stale(), a.calls)
	}
	if _, waits := s.RevertWaiting(); waits {
		t.Error("said to be a commit that was not confirmed")
	}
	if s.Tick() || a.calls != 1 {
		t.Error("tried again at once")
	}
	a.err = nil
	c.advance(RevertRetry + time.Second)
	if !s.Tick() || s.Stale() || a.calls != 2 || !slices.Contains(events, "services.restarted") {
		t.Fatalf("%v %d %v", s.Stale(), a.calls, events)
	}
	c.advance(time.Hour)
	if s.Tick() || a.calls != 2 {
		t.Error("goes on applying")
	}
}

// A restart that keeps failing is tried further and further apart, and never given up.
func TestARestartThatKeepsFailingIsSpacedOut(t *testing.T) {
	s, _, c, _ := newStore(t)
	a := &staleApplier{}
	s.applier = a
	mustCommit(t, s, 5060)
	a.err = &keepcalls.StaleError{Err: errors.New("rtpengine did not start")}
	rev := mustCandidate(t, s, 5099)
	_, _ = s.Commit("alice", rev, 0)
	a.calls = 0
	s.Tick()
	for i, w := range []time.Duration{30, 60, 120, 240, 480, 480, 480} {
		c.advance(w*time.Second - time.Second)
		s.Tick()
		c.advance(2 * time.Second)
		s.Tick()
		if a.calls != i+2 || !s.Stale() {
			t.Fatalf("after %v s: %d tries, stale %v", w, a.calls, s.Stale())
		}
	}
	a.err = nil
	if _, err := s.Rollback("alice", 1); err != nil || s.Stale() {
		t.Fatalf("a person rolls back to what runs: %v %v", err, s.Stale())
	}
}
