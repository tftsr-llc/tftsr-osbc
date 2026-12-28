// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// While the upgrade waits the node refuses every call, 911 included. A relay that goes on saying nothing is not waited for to the end of the wait: with no
// call up, the upgrade gives up after some minutes, and never ends anything because of it.
func TestAnUpgradeGivesUpOnARelayThatGoesOnNotAnswering(t *testing.T) {
	for _, drop := range []bool{false, true} {
		r := newEnvRig(t)
		start := r.now
		o := r.options(drop)
		o.DrainWait = 30 * time.Minute
		o.Leftovers = func() relay.Leftovers { return relay.Leftovers{Sessions: -1} }
		err := newEnv(o).Drain()
		if took := r.now.Sub(start); took < unknownWait || took > unknownWait+10*time.Second {
			t.Errorf("drop %v: after %s", drop, took)
		}
		if err == nil || !strings.Contains(err.Error(), "not been known") || strings.Contains(r.out.String(), "upgrade-dropping-calls") {
			t.Errorf("drop %v: %v %s", drop, err, r.out.String())
		}
	}
}

// A wait that is shorter than that ends at its limit, and drops nothing for an unknown answer either.
func TestAnUnknownAnswerNeverDropsAnything(t *testing.T) {
	r := newEnvRig(t)
	o := r.options(true)
	o.Leftovers = func() relay.Leftovers { return relay.Leftovers{Sessions: -1} }
	if err := newEnv(o).Drain(); err == nil || !strings.Contains(err.Error(), "not known") || strings.Contains(r.out.String(), "upgrade-dropping-calls") {
		t.Fatalf("%v %s", err, r.out.String())
	}
}

// Only an answer that is unknown time after time counts: one that is known in between starts the time again.
func TestAKnownAnswerStartsTheTimeForAnUnknownOneAgain(t *testing.T) {
	r := newEnvRig(t)
	start := r.now
	o := r.options(false)
	o.DrainWait = 30 * time.Minute
	o.Leftovers = func() relay.Leftovers {
		switch took := r.now.Sub(start); {
		case took >= 3*unknownWait:
			return relay.Leftovers{}
		case int(took/(unknownWait-10*time.Second))%2 == 1:
			return relay.Leftovers{Sessions: 1}
		}
		return relay.Leftovers{Sessions: -1}
	}
	if err := newEnv(o).Drain(); err != nil {
		t.Fatal(err)
	}
}
