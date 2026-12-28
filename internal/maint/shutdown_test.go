// SPDX-License-Identifier: AGPL-3.0-only

package maint

import (
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/deploy"
	"github.com/tftsr-llc/tftsr-osbc/internal/shutdown"
)

// The refusal of a shutdown is in the running service only: after the boot the SBC takes calls, with nothing to undo.
func TestTheRefusalOfAShutdownIsNotKept(t *testing.T) {
	r := newRig(t)
	r.pair(t) // also the active node of a pair with no standby: Quiesce refuses that one
	if err := r.h.ShutdownRefuse(); err != nil {
		t.Fatal(err)
	}
	if r.svc.running != "503" || r.saved(t) != 0 || r.record(t).Code != 0 {
		t.Fatalf("running %q saved %d record %+v", r.svc.running, r.saved(t), r.record(t))
	}
	n := len(r.svc.cmds)
	if err := r.h.ShutdownRefuse(); err != nil || len(r.svc.cmds) != n {
		t.Fatalf("set again: %v %q", err, r.svc.cmds)
	}
	if err := r.h.ShutdownAllow(); err != nil || r.svc.running != "" {
		t.Fatalf("%v %q", err, r.svc.running)
	}
}

// A quiesce that a person made stays as it is, with its answer, during the wait and after one that was given up.
func TestAShutdownLeavesAnOperatorsQuiesceAlone(t *testing.T) {
	r := newRig(t)
	if err := r.h.Quiesce(486); err != nil {
		t.Fatal(err)
	}
	if err := r.h.ShutdownRefuse(); err != nil || r.svc.running != "486" {
		t.Fatalf("%v %q", err, r.svc.running)
	}
	if err := r.h.ShutdownAllow(); err != nil || r.svc.running != "486" {
		t.Fatalf("%v %q", err, r.svc.running)
	}
}

// An upgrade takes calls again by itself: that does not cancel the restart that a person asked for.
func TestAResumeOfTheSoftwareDoesNotCancelAWait(t *testing.T) {
	r := newRig(t)
	if err := r.h.Resume(); err != nil {
		t.Fatal(err)
	}
	if shutdown.CancelledSince(r.root, r.now.Add(-time.Hour)) {
		t.Error("cancelled")
	}
}

// The refusal of a shutdown waits its turn behind whoever changes the maintenance state; taking calls again does not give up for that.
func TestTheRefusalOfAShutdownTakesTheLock(t *testing.T) {
	r := newRig(t)
	r.h.LockWait = 10 * time.Millisecond
	unlock, err := deploy.LockPair(r.root, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := r.h.ShutdownRefuse(); err == nil || r.svc.running != "" {
		t.Fatalf("%v %q", err, r.svc.running)
	}
	// no quiesce is recorded: taking calls cannot undo anybody's resume, and goes on without the lock
	r.svc.running = "503"
	if err := r.h.ShutdownAllow(); err != nil || r.svc.running != "" {
		t.Fatalf("%v %q", err, r.svc.running)
	}
	// a quiesce is recorded: whoever holds the lock may be ending it, and it must not be told again after that
	if err := r.h.writeRecord(Record{Code: 503, Since: r.now}); err != nil {
		t.Fatal(err)
	}
	if err := r.h.ShutdownAllow(); err == nil || r.svc.running != "" {
		t.Fatalf("%v %q", err, r.svc.running)
	}
}

// What the service refuses with is looked at under the lock: a resume that ends at that moment is seen.
func TestTheRefusalLooksAtTheServiceUnderTheLock(t *testing.T) {
	r := newRig(t)
	r.h.LockWait = 10 * time.Millisecond
	r.svc.running = "480"
	unlock, err := deploy.LockPair(r.root, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := r.h.ShutdownRefuse(); err == nil {
		t.Fatal("decided without the lock that nothing is to be done")
	}
}
