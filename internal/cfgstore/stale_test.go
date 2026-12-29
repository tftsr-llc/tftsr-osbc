// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// The services were started on new files that were taken back, and were not restarted on the old ones over a ringing 911 call. Only a person's commit or rollback
// restarts them: no apply that the machine makes by itself does, because the restart of the media relay cuts the audio of the calls that are answered.
func TestServicesLeftOnOtherFilesAreRestartedByAPersonOnly(t *testing.T) {
	a, _ := impactHost(t)
	var ran []string
	fail := false
	a.Restart = func(context.Context) error { ran = append(ran, "kamailio"); return nil }
	a.RestartMedia = func(context.Context) error { ran = append(ran, "relay"); return nil }
	held, underWay := false, false // the alarm was raised while a restart was under way, before any had failed
	a.RestartBoth = func(context.Context) error {
		if alarm, _ := keepcalls.Alarm(a.Root, time.Now()); alarm && !held {
			underWay = true
		}
		ran = append(ran, "both")
		if fail {
			fail = false // only the first start fails
			return errors.New("rtpengine did not start")
		}
		return nil
	}
	look := func(context.Context) (int, error) {
		if held && slices.Contains(ran, "both") {
			return 1, nil
		}
		return 0, nil
	}
	a.Ringing, a.Settle = look, look
	a.SignallingRuns = func(context.Context) bool { return true }
	left := func() (bool, bool) { return keepcalls.Stale(a.Root) }
	from := impactCfg()
	if err := a.Apply(from); err != nil {
		t.Fatal(err)
	}
	to := impactCfg()
	to.RTPEngine.MediaAddresses = []string{"192.0.2.11"}
	// the way back restarts them: nothing is left over
	fail, ran = true, nil
	if err := a.Apply(to); err == nil {
		t.Fatal("taken")
	}
	if is, _ := left(); is {
		t.Fatalf("a way back that went through: %v", ran)
	}
	// a 911 call rings when the restart has failed
	fail, held, ran = true, true, nil
	if err := a.Apply(to); err == nil || !strings.Contains(err.Error(), "config.services.stale") || !slices.Equal(ran, []string{"both"}) {
		t.Fatalf("held: %v %v", err, ran)
	}
	if is, relay := left(); !is || !relay {
		t.Fatalf("the note: %v %v", is, relay)
	}
	if alarm, _ := keepcalls.Alarm(a.Root, time.Now()); !alarm || underWay {
		t.Fatalf("the alarm: %v, while under way: %v", alarm, underWay)
	}
	// the same configuration again, as a revert, an interrupted change or a start of a service applies it: nothing is restarted
	held, ran = false, nil
	for _, apply := range []func(config.Config) error{a.Apply, a.ApplyCutting} {
		if err := apply(from); err != nil || len(ran) != 0 {
			t.Fatalf("with nobody asking: %v %v", err, ran)
		}
	}
	// one that changes the signalling restarts that alone, and the relay is still to be restarted
	signalling := impactCfg()
	signalling.Trunks[0].Port = 5099
	if err := a.Apply(signalling); err != nil || !slices.Equal(ran, []string{"kamailio"}) {
		t.Fatalf("the signalling: %v %v", err, ran)
	}
	if is, relay := left(); !is || !relay {
		t.Fatalf("the relay is forgotten: %v %v", is, relay)
	}
	// a person's: it waits for a ringing 911 call like any restart, then restarts both, once
	held, ran = true, []string{"both"}
	var r *keepcalls.RingingError
	if err := a.ApplyLeftOver(signalling, false); !errors.As(err, &r) || len(ran) != 1 {
		t.Fatalf("over the ringing call: %v %v", err, ran)
	}
	held, ran = false, nil
	if err := a.ApplyLeftOver(signalling, false); err != nil || !slices.Equal(ran, []string{"both"}) {
		t.Fatalf("both are restarted: %v %v", err, ran)
	}
	if is, _ := left(); is {
		t.Fatal("the note stays")
	}
	ran = nil
	if err := a.ApplyLeftOver(signalling, false); err != nil || len(ran) != 0 {
		t.Fatalf("once: %v %v", err, ran)
	}
}

// A sidecar that cannot be set up on the previous files again says nothing about the services of the calls.
func TestASidecarThatFailsOnTheWayBackLeavesNoNote(t *testing.T) {
	a, _ := impactHost(t)
	fail := false
	a.Restart = func(context.Context) error {
		if fail {
			fail = false
			return errors.New("kamailio did not start")
		}
		return nil
	}
	setups := 0
	a.LoSTSetup = func(context.Context) error {
		setups++
		if setups > 1 {
			return errors.New("the LoST sidecar did not start")
		}
		return nil
	}
	if err := a.Apply(impactCfg()); err != nil {
		t.Fatal(err)
	}
	setups, fail = 0, true
	to := impactCfg()
	to.LoST = &config.LoST{Servers: []string{"http://198.51.100.50:3100/lost"}, InsecureHTTP: true, DefaultTrunk: "carrier-a"}
	err := a.Apply(to)
	if err == nil || setups < 2 {
		t.Fatalf("%v, %d set-ups", err, setups)
	}
	if is, _ := keepcalls.Stale(a.Root); is {
		t.Fatalf("noted: %v", err)
	}
}

// personsApplier counts the applies that may restart what was left on other files.
type personsApplier struct {
	fakeApplier
	left int
}

func (a *personsApplier) ApplyLeftOver(c config.Config, _ bool) error { a.left++; return a.Apply(c) }

// The store passes on that a person asks; its own way back does not ask.
func TestOnlyAPersonsChangeAsksForTheServicesLeftOnOtherFiles(t *testing.T) {
	s, _, c, _ := newStore(t)
	a := &personsApplier{}
	s.applier = a
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	if _, err := s.Commit("alice", rev, time.Minute, RestartLeftOver()); err != nil || a.left != 1 {
		t.Fatalf("%v %d", err, a.left)
	}
	c.advance(2 * time.Minute)
	if !s.Tick() || a.left != 1 {
		t.Fatalf("the way back by itself: %d", a.left)
	}
	if _, err := s.Rollback("alice", 1); err != nil || a.left != 1 {
		t.Fatalf("%v %d", err, a.left)
	}
	if _, err := s.Rollback("alice", 1, RestartLeftOver()); err != nil || a.left != 2 {
		t.Fatalf("%v %d", err, a.left)
	}
}
