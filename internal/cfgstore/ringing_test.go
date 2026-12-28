// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// A change that restarts the signalling service is not made while a 911 call rings: nothing is touched, the network neither.
func TestARingingEmergencyCallRefusesTheChange(t *testing.T) {
	a, ran := impactHost(t)
	if err := a.Apply(impactCfg()); err != nil {
		t.Fatal(err)
	}
	ringing, asked := 0, 0
	var lerr error
	a.Ringing = func(context.Context) (int, error) { asked++; return ringing, lerr }
	to := impactCfg()
	to.Trunks[0].Host = "203.0.113.77"
	before := installedRoutes(t, a.Root)

	refused := func(what string, want int) {
		t.Helper()
		*ran = nil
		err := a.Apply(to)
		var r *keepcalls.RingingError
		if !errors.As(err, &r) || r.Calls != want {
			t.Fatalf("%s: %v", what, err)
		}
		for _, s := range []string{"kamailio", "relay", "msrp", "siprec", "lost", "i3", "firewall"} {
			if slices.Contains(*ran, s) {
				t.Errorf("%s: %s was touched: %v", what, s, *ran)
			}
		}
		if installedRoutes(t, a.Root) != before {
			t.Errorf("%s: the new files stayed", what)
		}
	}
	ringing = 1
	refused("a 911 call rings", 1)
	ringing, lerr = 0, errors.New("the unit failed")
	refused("it cannot be said", -1)
	lerr = nil

	// one that comes while the configuration is checked
	a.Ringing = func(context.Context) (int, error) {
		if slices.Contains(*ran, "check") {
			return 2, nil
		}
		return 0, nil
	}
	refused("a 911 call during the check", 2)

	// a person who typed the phrase: nobody is asked, and the change is made
	a.Ringing = func(context.Context) (int, error) { t.Error("asked"); return 1, nil }
	*ran = nil
	if err := a.ApplyCutting(to); err != nil || !slices.Contains(*ran, "kamailio") {
		t.Fatalf("forced: %v %v", err, *ran)
	}

	// what restarts nothing of the signalling does not ask
	again := to
	again.Trunks = slices.Clone(to.Trunks)
	if err := a.Apply(again); err != nil {
		t.Fatalf("no change: %v", err)
	}

	a.Ringing = func(context.Context) (int, error) { asked++; return 0, nil }
	asked, *ran = 0, nil
	if err := a.Apply(impactCfg()); err != nil || !slices.Contains(*ran, "kamailio") || asked == 0 {
		t.Fatalf("no 911 call rings: %v %v, asked %d", err, *ran, asked)
	}
}

// The helper of the SBC has a unit of the signalling service's user do the looking.
func TestTheHelperAsksThroughItsUnit(t *testing.T) {
	a := NewSystemApplier("/")
	if a.Ringing == nil {
		t.Fatal("the helper of the SBC does not look for ringing calls")
	}
	if got := ringingCommand; len(got) != 3 || got[1] != "start" || got[2] != "osbc-restart-guard.service" {
		t.Error(got)
	}
	if got := settleCommand; a.Settle == nil || len(got) != 3 || got[1] != "start" || got[2] != "osbc-restart-settle.service" {
		t.Error(got)
	}
}

// The look just before the restart is the one that also waits for the other calls that ring; the first one, before anything is touched, is not.
func TestTheLastLookBeforeTheRestartSettlesTheCalls(t *testing.T) {
	a, ran := impactHost(t)
	if err := a.Apply(impactCfg()); err != nil {
		t.Fatal(err)
	}
	var looks []string
	a.Ringing = func(context.Context) (int, error) { looks = append(looks, "first"); return 0, nil }
	ringing := 1
	a.Settle = func(context.Context) (int, error) {
		looks = append(looks, "last")
		if !slices.Contains(*ran, "check") || slices.Contains(*ran, "kamailio") {
			t.Errorf("not just before the restart: %v", *ran)
		}
		return ringing, nil
	}
	to := impactCfg()
	to.Trunks[0].Host = "203.0.113.77"
	*ran = nil
	var r *keepcalls.RingingError
	if err := a.Apply(to); !errors.As(err, &r) || slices.Contains(*ran, "kamailio") {
		t.Fatalf("a 911 call came: %v %v", err, *ran)
	}
	ringing, looks, *ran = 0, nil, nil
	if err := a.Apply(to); err != nil || !slices.Equal(looks, []string{"first", "last"}) {
		t.Fatalf("%v %v", err, looks)
	}
}
