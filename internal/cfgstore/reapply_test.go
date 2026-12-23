// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"errors"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// loadingApplier tells a load of the TLS profile from an apply, which is a restart.
type loadingApplier struct {
	*fakeApplier
	loads []config.Config
	err   error
}

func (l *loadingApplier) Reapply(c config.Config) error {
	if l.err != nil {
		return l.err
	}
	l.loads = append(l.loads, c)
	return nil
}

// The TLS profile of the running configuration is loaded again (it depends on the revocation lists kept), with no new version and no apply, and the notifier is
// told why.
func TestTheProfileOfTheRunningConfigurationIsLoadedAgainWithNoNewVersion(t *testing.T) {
	s, fa, _, _ := newStore(t)
	la := &loadingApplier{fakeApplier: fa}
	s.applier = la
	mustCommit(t, s, 5060)
	var got []Event
	s.SetNotify(func(e Event) { got = append(got, e) })
	n, versions := fa.count(), len(s.Versions())
	ok, err := s.Reapply("a revocation list was installed")
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	if fa.count() != n || len(la.loads) != 1 || la.loads[0].Trunks[0].Port != 5060 {
		t.Errorf("%d applies, %d loads", fa.count()-n, len(la.loads))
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
	la := &loadingApplier{fakeApplier: fa}
	s.applier = la
	mustCommit(t, s, 5060)
	var got []Event
	s.SetNotify(func(e Event) { got = append(got, e) })
	la.err = errors.New("the check failed")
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
	la := &loadingApplier{fakeApplier: fa}
	s.applier = la
	if ok, err := s.Reapply("x"); ok || err != nil || fa.count() != 0 || len(la.loads) != 0 {
		t.Errorf("nothing runs: %v %v", ok, err)
	}
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5061)
	if _, err := s.Commit("alice", rev, time.Minute); err != nil {
		t.Fatal(err)
	}
	n := fa.count()
	if ok, err := s.Reapply("x"); ok || err != nil || fa.count() != n || len(la.loads) != 0 {
		t.Errorf("a commit waits for its confirmation: %v %v", ok, err)
	}
}

func TestAnApplierThatCannotLoadTheProfileIsNotAskedForAnApplyInstead(t *testing.T) {
	s, fa, _, _ := newStore(t)
	mustCommit(t, s, 5060)
	n := fa.count()
	if ok, err := s.Reapply("x"); ok || !errors.Is(err, ErrApply) || fa.count() != n {
		t.Errorf("%v %v, %d applies", ok, err, fa.count()-n)
	}
}
