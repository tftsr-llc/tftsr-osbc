// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// activeRig is a node that has the role, with a standby that can take it.
func activeRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	for i := 0; i < 100 && r.n.State().Role != Active; i++ {
		_ = r.step(500 * time.Millisecond)
	}
	if r.n.State().Role != Active {
		t.Fatal("not active")
	}
	_ = r.step(2 * switchCooldown)
	r.peers.p = seenStandby()
	_ = r.step(500 * time.Millisecond)
	return r
}

func TestAPlannedSwitchoverIsRefusedWhileCallsWouldLoseTheirAudio(t *testing.T) {
	r := activeRig(t)
	r.n.SetPeerMedia(true, 3, 1)
	err := r.n.RequestSwitchover()
	if err == nil || !strings.Contains(err.Error(), "media of 3 calls") || !strings.Contains(err.Error(), "1 of them emergency") || !strings.Contains(err.Error(), `"3 CALLS LOSE THEIR AUDIO"`) {
		t.Fatalf("%v", err)
	}
	if r.n.Pair().Switchover.State != "idle" {
		t.Errorf("a refused request stands: %+v", r.n.Pair().Switchover)
	}
	for _, bad := range []string{"2 CALLS LOSE THEIR AUDIO", "CALLS MAY LOSE THEIR AUDIO", "3", "3 calls lose their audio", "9 GOATS"} {
		if r.n.RequestSwitchoverConfirmed(bad) == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	if m := r.n.Pair().Media; m == nil || *m != (PairMedia{State: MediaIncomplete, Missing: 3, Emergency: 1}) {
		t.Errorf("%+v", m)
	}
	was := r.peers.p
	r.peers.p = Peer{} // it lost its power: what it reported last is not true any more
	if m := r.n.Pair().Media; m == nil || m.State != MediaNotCompared {
		t.Errorf("%+v", m)
	}
	r.peers.p = was
	r.n.SetPeerMedia(true, 2, 0) // one has ended since the person read it
	if err := r.n.RequestSwitchoverConfirmed("3 CALLS LOSE THEIR AUDIO"); err != nil {
		t.Errorf("%v", err)
	}
}

func TestAStandbyThatStopsReportingIsNotComparedAndOneThatNeverDidDoesNotHoldAnUpgrade(t *testing.T) {
	r := activeRig(t)
	r.n.SetPeerMedia(false, 0, 0)
	if m := r.n.Pair().Media; m == nil || m.State != MediaNotCompared {
		t.Errorf("%+v", m)
	}
	if err := r.n.mediaHolds("", relay.Leftovers{}); err != nil {
		t.Errorf("an older standby: %v", err)
	}
	r.n.SetPeerMedia(true, 0, 0)
	if err := r.n.mediaHolds("", relay.Leftovers{}); err != nil {
		t.Errorf("complete: %v", err)
	}
	r.n.SetPeerMedia(false, 0, 0)
	if err := r.n.RequestSwitchover(); err == nil || !strings.Contains(err.Error(), SwitchoverPhrase(-1)) {
		t.Errorf("%v", err)
	}
	if err := r.n.RequestSwitchoverConfirmed(SwitchoverPhrase(-1)); err != nil {
		t.Errorf("%v", err)
	}
}

// A crash of the active node: whatever is missing, the standby takes the role as before.
func TestATakeoverAfterAFailureNeverWaitsForTheMedia(t *testing.T) {
	r := newRig(t, 2)
	r.n.Policy = PromoteOnFenceFailure
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 3, Fresh: true, Ready: true, GatewayKnown: true, Gateway: true}
	r.settle()
	r.n.SetSessionsMissing(true, 40, 3)
	_ = r.step(time.Second)
	r.peers.p = Peer{}
	for i := 0; i < 60 && r.n.State().Role != Active; i++ {
		_ = r.step(500 * time.Millisecond)
		time.Sleep(time.Millisecond) // the fence runs beside
	}
	if r.n.State().Role != Active {
		t.Errorf("%+v %v", r.n.State(), r.al.conds)
	}
}

func TestAStopWaitsForTheMediaForABoundedTime(t *testing.T) {
	for name, c := range map[string]struct {
		missing  func(since time.Duration) int
		min, max time.Duration
	}{
		"nothing is missing":  {func(time.Duration) int { return 0 }, 0, 200 * time.Millisecond},
		"it is soon complete": {func(d time.Duration) int { return b2n(d < 300*time.Millisecond) }, 300 * time.Millisecond, 800 * time.Millisecond},
		"never":               {func(time.Duration) int { return 2 }, time.Second, 1600 * time.Millisecond},
	} {
		parent, stop := context.WithCancel(context.Background())
		start := time.Now()
		var said []string
		ctx, cancel := holdStop(parent, func() int { return c.missing(time.Since(start)) }, time.Second, func(f string, _ ...any) { said = append(said, f) })
		stop()
		<-ctx.Done()
		if d := time.Since(start); d < c.min || d > c.max {
			t.Errorf("%s: %s", name, d)
		}
		if (name == "never") != (len(said) == 2) {
			t.Errorf("%s: %q", name, said)
		}
		cancel()
	}
}

func TestTheStandbyReportsWhatItLacksToTheActiveNode(t *testing.T) {
	g := newListRig(t)
	g.own.keys["sos"] = "osbc-emergency"
	g.peer.keys[syncLackKey] = "0 0" // what this node said before it was restarted
	g.told(t, "sos")
	if g.compared || g.peer.keys[syncLackKey] != syncNotYet {
		t.Errorf("one list says nothing yet, but that this standby compares: %q", g.peer.keys[syncLackKey])
	}
	g.told(t, "sos")
	if !g.compared || g.peer.keys[syncLackKey] != "1 1" {
		t.Errorf("%v %q", g.compared, g.peer.keys[syncLackKey])
	}
	g.r.err = errors.New("the relay does not answer")
	g.own.keys[syncListKey] = "99\nsos"
	if err := g.s.Round(context.Background()); err == nil || g.peer.keys[syncLackKey] != syncNotYet {
		t.Errorf("a standby that cannot compare still says something: %v %q", err, g.peer.keys[syncLackKey])
	}
	// and the active node reads it
	g = newListRig(t)
	g.role = Active
	for report, want := range map[string][3]int{"3 1": {1, 3, 1}, "0 0": {1, 0, 0}, "": {}, "x": {}, "1 2": {}, "-1 0": {}, "1": {}} {
		g.own.keys[syncLackKey] = report
		if g.round(t); g.peer3 != want {
			t.Errorf("%q: %v", report, g.peer3)
		}
	}
}

// A standby that was just restarted has compared nothing yet. It says so, and a node that never heard a number from it does not take it for one of an older release.
func TestAStandbyThatHasNotComparedYetHoldsAPlannedSwitchover(t *testing.T) {
	g := newListRig(t)
	g.role = Active
	compares := 0
	g.s.PeerCompares = func() { compares++ }
	if g.round(t); compares != 0 {
		t.Error("a standby that writes nothing")
	}
	g.own.keys[syncLackKey] = syncNotYet
	if g.round(t); compares != 1 || g.peer3 != [3]int{} {
		t.Errorf("%d %v", compares, g.peer3)
	}
	r := activeRig(t)
	r.n.SetPeerCompares()
	if err := r.n.RequestSwitchover(); err == nil || !strings.Contains(err.Error(), SwitchoverPhrase(-1)) {
		t.Errorf("%v", err)
	}
}

func TestTheConfirmedSwitchoverReachesTheNodeFromBothSides(t *testing.T) {
	asUID(t, 4242)
	n := &confirmSwitch{}
	p := startControl(t, 4242, n)
	if err := AskSwitchoverConfirmed(context.Background(), p, 4242, SwitchoverPhrase(3)); err != nil || n.phrase != SwitchoverPhrase(3) || n.calls != 0 {
		t.Errorf("%v %q %d", err, n.phrase, n.calls)
	}
	if err := AskSwitchoverConfirmed(context.Background(), p, 4242, strings.Repeat("x", maxPhrase+1)); err == nil {
		t.Error("a phrase without a bound")
	}
}

type confirmSwitch struct {
	fakeSwitch
	phrase string
}

func (c *confirmSwitch) RequestSwitchoverConfirmed(p string) error { c.phrase = p; return nil }
