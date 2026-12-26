// SPDX-License-Identifier: AGPL-3.0-only

package maint

import "testing"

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
