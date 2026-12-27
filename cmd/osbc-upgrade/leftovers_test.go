// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// A session of the media relay without a call record is in no count of calls: the upgrade waits for it while it carries audio.
func TestTheUpgradeWaitsForSessionsWithoutACallRecordThatCarryAudio(t *testing.T) {
	r := newEnvRig(t)
	start, silentAfter := r.now, 30*time.Second
	o := r.options(false)
	o.Leftovers = func() relay.Leftovers {
		if r.now.Sub(start) < silentAfter {
			return relay.Leftovers{Sessions: 1}
		}
		return relay.Leftovers{}
	}
	if err := newEnv(o).Drain(); err != nil || r.now.Sub(start) < silentAfter {
		t.Fatalf("%v after %s", err, r.now.Sub(start))
	}
}

func TestTheUpgradeStopsWhenSuchASessionStillCarriesAudioAtTheEndOfTheWait(t *testing.T) {
	for name, c := range map[string]struct {
		left relay.Leftovers
		says string
	}{
		"audio":     {relay.Leftovers{Sessions: 2}, "2 sessions of the media relay without a call record"},
		"not known": {relay.Leftovers{Sessions: -1}, "not known"},
	} {
		for _, drop := range []bool{false, true} {
			r := newEnvRig(t)
			o := r.options(drop)
			o.Leftovers = func() relay.Leftovers { return c.left }
			err := newEnv(o).Drain()
			if drop && c.left.Sessions > 0 { // the person chose to end what is left, and was asked about it where they chose
				if err != nil || !strings.Contains(r.out.String(), "upgrade-dropping-calls") {
					t.Errorf("%s, dropping: %v %s", name, err, r.out.String())
				}
			} else if err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
}

// A relay that runs without the signalling service still carries audio: no call record is not no audio.
func TestSessionsAreLookedAtAlsoWhenTheSignallingServiceDoesNotRun(t *testing.T) {
	r := newEnvRig(t)
	r.outs["systemctl show kamailio"] = "ActiveState=inactive\n"
	o := r.options(false)
	o.Leftovers = func() relay.Leftovers { return relay.Leftovers{Sessions: 1} }
	if err := newEnv(o).Drain(); err == nil {
		t.Fatal("went on")
	}
}

// Without a stand-in the relay of this host is asked: one that cannot be opened is not known, and the upgrade does not go on over it.
func TestTheUpgradeAsksTheRelayOfThisHost(t *testing.T) {
	r := newEnvRig(t)
	o := r.options(false)
	o.Leftovers = nil
	if err := newEnv(o).Drain(); err == nil || !strings.Contains(err.Error(), "not known") {
		t.Fatalf("%v", err)
	}
	r2 := newEnvRig(t)
	r2.outs["systemctl show rtpengine"] = "ActiveState=inactive\n"
	o = r2.options(false)
	o.Leftovers = nil
	if err := newEnv(o).Drain(); err != nil {
		t.Fatalf("a relay that does not run carries no audio: %v", err)
	}
}
