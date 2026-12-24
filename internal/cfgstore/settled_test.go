// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func TestTheStoreIsSettledOnlyWhenNoChangeIsBeingMadeOrWaits(t *testing.T) {
	ap := &fakeApplier{}
	s, err := Open(filepath.Join(t.TempDir(), "store"), ap)
	if err != nil {
		t.Fatal(err)
	}
	if s.Settled() {
		t.Error("settled with nothing that runs")
	}
	commit := func(port int, confirm time.Duration) error {
		rev, err := s.SetCandidate("a", s.CandidateRevision(), cfg(port))
		if err != nil {
			return err
		}
		_, err = s.Commit("a", rev, confirm)
		return err
	}
	if err := commit(5060, 0); err != nil || !s.Settled() {
		t.Fatalf("%v %v", err, s.Settled())
	}
	ap.mu.Lock()
	ap.entered, ap.release = make(chan struct{}), make(chan struct{})
	ap.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- commit(5061, time.Minute) }()
	<-ap.entered
	if s.Settled() {
		t.Error("settled while a commit is applied")
	}
	close(ap.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if s.Settled() {
		t.Error("settled while a commit waits for its confirmation")
	}
	if s.WhileSettled(cfg(5061), func() {}) {
		t.Error("ran while a commit waits for its confirmation")
	}
	if err := s.Confirm("a"); err != nil || !s.Settled() {
		t.Fatalf("%v %v", err, s.Settled())
	}
	ap.mu.Lock()
	ap.entered = nil
	ap.mu.Unlock()
	if s.WhileSettled(cfg(5060), func() {}) {
		t.Error("ran for a configuration that does not run")
	}
	// a commit waits until it is done, and asks then whether this node is still the owner of the configuration
	in, out := make(chan struct{}), make(chan struct{})
	ran := make(chan bool, 1)
	go func() { ran <- s.WhileSettled(cfg(5061), func() { close(in); <-out }) }()
	<-in
	go func() { done <- commit(5062, 0) }()
	select {
	case err := <-done:
		t.Fatalf("a commit went on: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(out)
	if err := <-done; err != nil || !<-ran {
		t.Fatal(err)
	}
}

func TestATimingTheTwoNodesCouldNotRunSideBySideIsRefused(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "store"), &fakeApplier{})
	if err != nil {
		t.Fatal(err)
	}
	s.SetHASettingsCheck(func(config.Config) error { return nil })
	commit := func(hb, dead int) error {
		c := pairNode()
		c.HA.HeartbeatMS, c.HA.DeadMS = hb, dead
		rev, err := s.SetCandidate("a", s.CandidateRevision(), c)
		if err != nil {
			return err
		}
		_, err = s.Commit("a", rev, 0)
		return err
	}
	for _, x := range []struct {
		hb, dead int
		ok       bool
	}{{500, 3000, true}, {100, 600, false}, {5000, 30000, false}, {100, 3000, true}, {100, 600, true}, {100, 30000, true}, {100, 3000, true}} {
		if err := commit(x.hb, x.dead); (err == nil) != x.ok || (err != nil && !errors.Is(err, ErrInvalid)) {
			t.Errorf("%d/%d: %v", x.hb, x.dead, err)
		}
	}
	if _, err := s.Rollback("a", 1); err != nil { // 500/3000 again, from 100/3000
		t.Error(err)
	}
}

// Two steps that are each small enough are one big one for a node that has not taken the first: the second waits for it.
func TestATimingIsNotChangedAgainBeforeTheHAServiceRunsOnTheLastOne(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "store"), &fakeApplier{})
	if err != nil {
		t.Fatal(err)
	}
	taken := errors.New("the HA service still runs on the settings of before")
	asked := 0
	s.SetHASettingsCheck(func(run config.Config) error {
		asked++
		if !s.mu.TryLock() {
			t.Error("asked with the store locked: it may take seconds")
		} else {
			s.mu.Unlock()
		}
		return taken
	})
	commit := func(hb, dead, port int) error {
		c := pairNode()
		c.HA.HeartbeatMS, c.HA.DeadMS = hb, dead
		c.Trunks[0].Port = port
		rev, err := s.SetCandidate("a", s.CandidateRevision(), c)
		if err != nil {
			return err
		}
		_, err = s.Commit("a", rev, 0)
		return err
	}
	if err := commit(500, 3000, 5060); err != nil {
		t.Fatal(err)
	}
	if err := commit(500, 3000, 5061); err != nil || asked != 0 {
		t.Fatalf("a change of something else: %v, asked %d", err, asked)
	}
	if err := commit(100, 3000, 5061); !errors.Is(err, ErrInvalid) || !errors.Is(err, taken) {
		t.Fatalf("%v", err)
	}
	taken = nil
	if err := commit(100, 3000, 5061); err != nil {
		t.Fatal(err)
	}
	taken = errors.New("not yet")
	if _, err := s.Rollback("a", 1); !errors.Is(err, taken) {
		t.Fatalf("%v", err)
	}
}

// A node that starts again with new addresses on both heartbeat paths does not hear its healthy peer, and powers it off. Two commits, one for each path, are the same
// for a node that has not taken the first.
func TestTheAddressesOfTheHeartbeatPathsAreChangedOneAtATime(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "store"), &fakeApplier{})
	if err != nil {
		t.Fatal(err)
	}
	var waits error
	asked := 0
	s.SetHAPathCheck(func(config.Config) error {
		asked++
		if !s.mu.TryLock() {
			t.Error("asked with the store locked: it may take seconds")
		} else {
			s.mu.Unlock()
		}
		return waits
	})
	commit := func(link, second string) error {
		c := pairNode()
		c.HA.Link.Peer, c.HA.Second.Peer = link, second
		rev, err := s.SetCandidate("a", s.CandidateRevision(), c)
		if err != nil {
			return err
		}
		_, err = s.Commit("a", rev, 0)
		return err
	}
	if err := commit("172.16.0.2", "10.0.0.6"); err != nil || asked != 0 {
		t.Fatalf("%v, asked %d", err, asked)
	}
	c := pairNode()
	c.Interfaces[2].Addresses = []string{"172.16.0.1/29"}
	c.HA.Link.Peer, c.HA.Second.Peer = "172.16.0.3", "10.0.0.7"
	rev, err := s.SetCandidate("a", s.CandidateRevision(), c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit("a", rev, 0); !errors.Is(err, ErrInvalid) || asked != 0 {
		t.Fatalf("both at once: %v, asked %d", err, asked)
	}
	if err := commit("172.16.0.2", "10.0.0.7"); err != nil || asked != 1 {
		t.Fatalf("one path: %v, asked %d", err, asked)
	}
	waits = errors.New("the last change waits")
	if err := commit("172.16.0.2", "10.0.0.8"); !errors.Is(err, ErrInvalid) || !errors.Is(err, waits) {
		t.Fatalf("while one waits: %v", err)
	}
	if _, err := s.Rollback("a", 1); !errors.Is(err, waits) {
		t.Fatalf("a rollback while one waits: %v", err)
	}
	waits = nil
	if _, err := s.Rollback("a", 1); err != nil {
		t.Fatal(err)
	}
}

// Whoever opens the store without asking the HA service changes neither the paths nor the timing of the heartbeats: a healthy peer would be powered off.
func TestAStoreWithoutItsQuestionsRefusesWhatNeedsThem(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "store"), &fakeApplier{})
	if err != nil {
		t.Fatal(err)
	}
	commit := func(change func(c *config.Config)) error {
		c := pairNode()
		change(&c)
		if may := s.MayCommit(c); may != nil {
			if rev, err := s.SetCandidate("a", s.CandidateRevision(), c); err == nil {
				if _, err := s.Commit("a", rev, 0); err == nil {
					t.Error("MayCommit refused what a commit takes")
				}
			}
			return may
		}
		rev, err := s.SetCandidate("a", s.CandidateRevision(), c)
		if err != nil {
			return err
		}
		_, err = s.Commit("a", rev, 0)
		return err
	}
	if err := commit(func(*config.Config) {}); err != nil {
		t.Fatal(err)
	}
	if err := commit(func(c *config.Config) { c.Trunks[0].Port = 5077 }); err != nil {
		t.Error(err)
	}
	for name, f := range map[string]func(c *config.Config){
		"one path": func(c *config.Config) { c.HA.Second.Peer = "10.0.0.7" }, "timing": func(c *config.Config) { c.HA.DeadMS = 4000 },
	} {
		if err := commit(f); !errors.Is(err, ErrInvalid) || !errors.Is(err, errNoHACheck) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := s.Rollback("a", 1); err != nil {
		t.Error("a rollback that changes no heartbeat:", err)
	}
}

func TestAChangeThatWaitsIsTakenBackAtOnce(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "store")
	s, err := Open(dir, &fakeApplier{})
	if err != nil {
		t.Fatal(err)
	}
	put := func(port int, wait time.Duration) {
		t.Helper()
		rev, err := s.SetCandidate("a", s.CandidateRevision(), cfg(port))
		if err == nil {
			_, err = s.Commit("a", rev, wait)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	put(5060, 0)
	if err := s.RevertNow(); !errors.Is(err, ErrNoPending) {
		t.Fatal(err)
	}
	put(5061, MinConfirm)
	if p, err := ReadPending(dir); err != nil || p == nil || p.Version != 2 {
		t.Fatal(p, err)
	}
	if err := s.MayCommit(cfg(5062)); !errors.Is(err, ErrPending) {
		t.Error(err)
	}
	if err := s.RevertNow(); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.Running(); c.Listen.UDPPort != 5060 {
		t.Error(c.Listen)
	}
	if p, err := ReadPending(dir); err != nil || p != nil {
		t.Error(p, err)
	}
}

// With nobody to ask the change is made, and its version says so, also after a trial; the version of another change does not.
func TestAPathThatNobodyCheckedIsInTheVersion(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "store"), &fakeApplier{})
	if err != nil {
		t.Fatal(err)
	}
	s.SetHAPathCheck(func(config.Config) error { return ErrPathsUnchecked })
	for i, c := range []struct {
		peer      string
		port      int
		unchecked bool
	}{{"172.16.0.2", 5060, false}, {"172.16.0.3", 5060, true}, {"172.16.0.3", 5061, false}} {
		p := pairNode()
		p.Interfaces[2].Addresses = []string{"172.16.0.1/29"}
		p.HA.Link.Peer, p.Listen.UDPPort = c.peer, c.port
		if err := s.MayCommit(p); err != nil {
			t.Fatal(err)
		}
		rev, err := s.SetCandidate("a", s.CandidateRevision(), p)
		if err != nil {
			t.Fatal(err)
		}
		if v, err := s.Commit("a", rev, 0); err != nil || v.HAPathsUnchecked != c.unchecked {
			t.Errorf("%d: %+v %v", i, v, err)
		}
	}
	if v, err := s.Rollback("a", 1); err != nil || !v.HAPathsUnchecked {
		t.Errorf("a rollback: %+v %v", v, err)
	}
}
