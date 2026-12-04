// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"errors"
	"testing"
	"time"
)

// A configuration that is running is made live again (what it is rendered to depends on more than the configuration: the revocation lists kept), with no new
// version, and the notifier is told why.
func TestTheRunningConfigurationIsAppliedAgainWithNoNewVersion(t *testing.T) {
	s, fa, _, _ := newStore(t)
	mustCommit(t, s, 5060)
	var got []Event
	s.SetNotify(func(e Event) { got = append(got, e) })
	n, versions := fa.count(), len(s.Versions())
	ok, err := s.Reapply("a revocation list was installed")
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	if fa.count() != n+1 || fa.last().Trunks[0].Port != 5060 {
		t.Errorf("not applied again: %d", fa.count())
	}
	if len(s.Versions()) != versions {
		t.Error("a new version was made")
	}
	if len(got) != 1 || got[0].Kind != "reapply" || got[0].Detail["reason"] != "a revocation list was installed" {
		t.Errorf("%+v", got)
	}
}

func TestAReapplyThatFailsIsToldAndLeavesWhatRuns(t *testing.T) {
	s, fa, _, _ := newStore(t)
	mustCommit(t, s, 5060)
	var got []Event
	s.SetNotify(func(e Event) { got = append(got, e) })
	fa.mu.Lock()
	fa.failing, fa.err = 1, errors.New("the check failed")
	fa.mu.Unlock()
	ok, err := s.Reapply("x")
	if err == nil || ok || !errors.Is(err, ErrApply) {
		t.Errorf("%v %v", ok, err)
	}
	if len(got) != 1 || got[0].Kind != "reapply.failed" {
		t.Errorf("%+v", got)
	}
	if r, _ := s.Running(); r.Trunks[0].Port != 5060 {
		t.Error("what runs changed")
	}
}

func TestNothingIsAppliedAgainWithNothingRunningOrAChangeUnconfirmed(t *testing.T) {
	s, fa, _, _ := newStore(t)
	if ok, err := s.Reapply("x"); ok || err != nil || fa.count() != 0 {
		t.Errorf("nothing runs: %v %v", ok, err)
	}
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5061)
	if _, err := s.Commit("alice", rev, time.Minute); err != nil {
		t.Fatal(err)
	}
	n := fa.count()
	if ok, err := s.Reapply("x"); ok || err != nil || fa.count() != n {
		t.Errorf("a commit waits for its confirmation: %v %v", ok, err)
	}
}
