// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// What a peer says while something slow goes on: a fence that logs in, a power off that takes effect, a path that holds heartbeats back, two gateways that come and go.

func (w *world) cutAll(v bool) { w.cut = [2][2]bool{{v, v}, {v, v}} }

// The peer comes back on other addresses, says so and is silent again while the fence logs in: the order is not given.
func TestTheWordOfThePeerStopsAnOrderThatIsNotGivenYet(t *testing.T) {
	for at := time.Duration(0); at <= 12*time.Second; at += 500 * time.Millisecond { // when it is heard, while the fence logs in or just before or after that
		for _, addr := range [][2]int{{1, 1}, {1, 0}} {
			w := aPair(t, 1)
			a, b := w.nodes[0], w.nodes[1]
			a.login = 12 * time.Second
			w.cutAll(true)
			w.run(3*time.Second + at)
			w.cutAll(false)
			w.run(1500 * time.Millisecond)
			if !a.on {
				continue
			}
			a.moves(addr, true) // the world fails when it is powered off
			w.run(time.Second)
			w.cutAll(true)
			w.run(3 * time.Minute)
			if b.tr.Goodbyes() == 0 || w.orders != 0 || !a.on || b.n.formed {
				w.fail("heard after %v: %d words, %d power offs, formed %v", at, b.tr.Goodbyes(), w.orders, b.n.formed)
			}
		}
	}
	for _, policy := range []FencePolicy{HoldOnFenceFailure, PromoteOnFenceFailure} { // the same without a world: also right after the last look
		c := &bmc{on: true}
		r := handNode(t, 1, true, c)
		r.n.Policy = policy
		c.during = func() { r.life.byes++ }
		r.run(20 * time.Second)
		if c.offs != 0 || r.n.State().Role != Standby || r.n.formed {
			t.Errorf("policy %v: %d orders, %v", policy, c.offs, r.n.State().Role)
		}
	}
}

// The active node is silent, is powered off, and comes back on other addresses while the power off takes effect: it goes off all the same, and the other node goes by
// that. The controller is asked once more, and no second order is given.
func TestAPowerOffThatIsConfirmedCountsAlsoWhenThePeerSpokeMeanwhile(t *testing.T) {
	t.Parallel() // a simulation of its own: minutes on a slow machine
	for _, policy := range []FencePolicy{HoldOnFenceFailure, PromoteOnFenceFailure} {
		for _, addr := range [][2]int{{0, 0}, {1, 0}, {0, 1}, {1, 1}} {
			for at := time.Duration(0); at <= 14*time.Second; at += 500 * time.Millisecond {
				w := aPair(t, 1)
				a, b := w.nodes[0], w.nodes[1]
				b.n.Policy, a.slow = policy, 14*time.Second
				w.cutAll(true)
				w.run(5*time.Second + at)
				if !a.on {
					continue
				}
				a.moves(addr, false)
				w.cutAll(false)
				w.run(time.Minute)
				if a.on || !b.vip.held || w.orders != 1 {
					w.fail("policy %v, %v after %v: node 1 is on %v, node 2 is %s, %d orders", policy, addr, at, a.on, roleName(b.n.State().Role), w.orders)
				}
			}
		}
	}
}

// That a controller confirmed the power off holds until the peer is heard again, or its controller says that it is on.
func TestAConfirmedPowerOffEndsWithTheNextSignOfThePeer(t *testing.T) {
	for _, c := range []struct {
		name   string
		then   func(r *handRig, c *bmc)
		active bool
		offs   int
	}{
		{"it stays off", func(*handRig, *bmc) {}, true, 1},
		{"it was switched on", func(_ *handRig, c *bmc) { c.on = true }, false, 1},
		{"it is heard and is silent again", func(r *handRig, _ *bmc) {
			r.life.p = Peer{OnLink: true, Role: Standby, Gateway: true, GatewayKnown: true, Ready: true}
			r.run(6 * time.Second)
			r.life.p = Peer{}
		}, false, 1},
	} {
		b := &bmc{on: true}
		r := handNode(t, 2, true, b)
		r.life.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 3, Gateway: true, GatewayKnown: true, Ready: true}
		r.run(5 * time.Second)
		r.n.Fence = func(ctx context.Context) error {
			err := b.fence(ctx)
			if err == nil && !askOnly(ctx) {
				r.life.byes++ // the word comes after the order
			}
			return err
		}
		r.life.p = Peer{}
		for i := 0; b.offs == 0 && i < 20; i++ {
			_ = r.step(250 * time.Millisecond)
		}
		if b.offs != 1 || r.n.State().Role != Standby || r.n.formed {
			t.Fatalf("%s: %d orders, %v, formed %v", c.name, b.offs, r.n.State().Role, r.n.formed)
		}
		c.then(r, b)
		r.run(2 * time.Minute)
		if (r.n.State().Role == Active) != c.active || b.offs != c.offs {
			t.Errorf("%s: %v, %d orders", c.name, r.n.State().Role, b.offs)
		}
		if asked := b.asked; asked > 1 { // "on" ends it: the controller is not asked at every step
			t.Errorf("%s: asked %d times", c.name, asked)
		}
	}
}

// A controller that confirmed the power off and does not answer the question after it is asked again, as a fence is.
func TestAQuestionThatIsNotAnsweredIsAskedAgain(t *testing.T) {
	in := sb(gone, FenceNotTried, HoldOnFenceFailure)
	in.Formed, in.WasOff = false, true
	for _, c := range []struct {
		f      FenceState
		policy FencePolicy
		want   Action
	}{
		{FenceNotTried, HoldOnFenceFailure, AskThenPromote}, {FenceNotTried, PromoteOnFenceFailure, AskThenPromote}, {FenceDone, HoldOnFenceFailure, Promote},
		{FenceFailed, HoldOnFenceFailure, Wait}, {FenceFailed, PromoteOnFenceFailure, Promote},
	} {
		if in.Fence, in.OnFenceFailure = c.f, c.policy; Decide(in) != c.want {
			t.Errorf("%v %v: %v, want %v", c.f, c.policy, Decide(in), c.want)
		}
	}
	w := aPair(t, 1)
	a, b := w.nodes[0], w.nodes[1]
	a.slow, a.noNote = 14*time.Second, true // node 2 is not told that node 1 leaves the role to it
	w.cutAll(true)
	w.run(12 * time.Second)
	a.moves([2]int{1, 0}, false)
	w.cutAll(false)
	for a.on {
		w.run(worldTick)
	}
	a.bmc = false
	w.run(20 * time.Second)
	if b.vip.held {
		w.fail("the controller does not answer, and nobody chose to go on")
	}
	a.bmc = true
	w.run(time.Minute)
	if !b.vip.held || w.orders != 1 {
		w.fail("not taken over: %d orders", w.orders)
	}
}

// What the controller said before the word of the peer does not count after it.
func TestTheResultOfTheFenceEndsWithTheWordOfThePeer(t *testing.T) {
	for _, f := range []FenceState{FenceFailed, FenceDone} {
		r := handNode(t, 1, true, &bmc{})
		r.run(5 * time.Second)
		r.n.fence, r.n.fenceFails, r.n.fenceCause, r.n.fenceHeard = f, 2, "no answer", true
		r.life.byes++
		r.n.look(r.now)
		if r.n.fence != FenceNotTried || r.n.fenceFails != 0 || r.n.fenceCause != "" || r.n.fenceHeard {
			t.Errorf("%v: %v, %d failures, %q", f, r.n.fence, r.n.fenceFails, r.n.fenceCause)
		}
	}
}

// The record is written at once after the word, also in the ten seconds after a write that failed: a start must not find what was.
func TestTheRecordIsWrittenAtOnceAfterTheWord(t *testing.T) {
	r := handNode(t, 1, false, nil)
	r.life.p = seenStandby()
	r.life.p.OnSecond = false
	r.mem.err = errors.New("no space left")
	r.run(5 * time.Second)
	if !r.n.keepAt.After(r.now) {
		t.Fatal("no write failed")
	}
	r.mem.err = nil
	n := r.mem.kept
	r.life.byes++
	r.n.look(r.now)
	if r.mem.kept != n+1 {
		t.Errorf("%d writes", r.mem.kept-n)
	}
}

// A heartbeat that a path held back says what was: it proves no round trip any more, so its word does not count, however long the path was silent.
func TestAWordThatWasHeldBackDoesNotCount(t *testing.T) {
	a, b := newPair(t)
	now := now0
	st := state(Standby, 5)
	moving := st
	moving.Moves = true
	beat := func(s State) []byte {
		must(t, b.Receive(PathSecond, a.BuildFor(PathSecond, state(Standby, 0), now), now))
		held := b.BuildFor(PathLink, s, now)
		_ = a.Receive(PathSecond, b.BuildFor(PathSecond, s, now), now)
		now = now.Add(500 * time.Millisecond)
		return held
	}
	beat(moving)
	held := beat(moving)
	n := a.Goodbyes()
	if n == 0 {
		t.Fatal("the word on the other path did not count")
	}
	for range 7200 {
		beat(st)
	}
	_ = a.Receive(PathLink, held, now)
	if a.Goodbyes() != n {
		t.Error("it counts an hour later")
	}
}

// Late is for a peer whose last word is some heartbeats old, long before the path counts as down.
func TestAPeerWhoseHeartbeatsStopIsLate(t *testing.T) {
	a, b := newPair(t)
	handshake(t, a, state(Standby, 0), b, state(Standby, 5), now0)
	must(t, a.Receive(PathLink, b.Build(state(Standby, 5), now0), now0))
	for _, d := range []time.Duration{0, 600, 700, 1900} {
		d *= time.Millisecond
		if p := a.Peer(now0.Add(d)); !p.OnLink || p.Late != (d > dead/3) {
			t.Errorf("after %v: seen %v, late %v", d, p.OnLink, p.Late)
		}
	}
}

// The disk takes the new record and then fails to confirm it: the node looks at what is there now, so that it takes out what is not so any more.
func TestARecordThatWasReplacedAndNotConfirmed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "peer-heard")
	r := OpenPairRecord(p, key, ownAddresses())
	must(t, r.Keep([2]bool{true, false}))
	r.replace = func(d *os.Root, n, c string) error {
		return errors.Join(replaceFile(d, n, c), errors.New("the flush failed"))
	}
	if r.Keep(bothPaths) == nil || r.Formed() {
		t.Error("it counts")
	}
	r.Forget()
	r.replace = replaceFile
	must(t, r.Keep([2]bool{true, false}))
	if r.Formed() || r.Stale() || OpenPairRecord(p, key, ownAddresses()).Proved() != [2]bool{true, false} {
		t.Errorf("a start finds %v", OpenPairRecord(p, key, ownAddresses()).Proved())
	}
	// a forgetting that is not confirmed is made sure of
	must(t, r.Keep(bothPaths))
	r.Forget()
	r.replace = func(d *os.Root, n, c string) error {
		return errors.Join(replaceFile(d, n, c), errors.New("the flush failed"))
	}
	if r.Keep([2]bool{}) == nil {
		t.Error("no error")
	}
	r.replace = replaceFile
	must(t, r.Keep([2]bool{}))
	if OpenPairRecord(p, key, ownAddresses()).Proved() != [2]bool{} || r.Stale() {
		t.Error("the old record is there")
	}
}

// A service that starts on other addresses and ends before its first step takes the addresses of before out of its record all the same.
func TestAStartOnOtherAddressesIsWrittenDownBeforeTheFirstStep(t *testing.T) {
	p := filepath.Join(t.TempDir(), "peer-heard")
	must(t, OpenPairRecord(p, key, ownAddresses()).Keep(bothPaths))
	r := newRig(t, 1)
	n := &Node{ID: 1, PeerID: 2, Peers: r.peers, VIP: r.vip, Alarms: r.al, Dead: time.Second, Gateway: r.n.Gateway, Now: r.n.Now,
		Memory: OpenPairRecord(p, key, onAddresses("172.16.0.1", "172.16.0.9", "10.0.0.5", "10.0.0.6"))}
	must(t, n.Start(context.Background()))
	if got := OpenPairRecord(p, key, ownAddresses()).Proved(); got != [2]bool{false, true} {
		t.Errorf("%v", got)
	}
}

// Node 1 is active. The gateways of both go and come back, and in these seconds both paths go: a node that handed over and one that has its gateway again must not both
// have the role. With a fence there is one in the end.
func TestAHandOverWithGatewaysLostOnBothLeavesOneActiveNode(t *testing.T) {
	t.Parallel() // a simulation of its own: minutes on a slow machine
	seeds := int64(200)
	if testing.Short() {
		seeds = 60
	}
	for _, fence := range []bool{true, false} {
		two, none := gatewaysLostOnBoth(t, seeds, fence)
		t.Logf("fence %v: two active %d times, none %d times, of %d", fence, two, none, seeds)
		if two != 0 || fence && none != 0 {
			t.Error("not one active node")
		}
	}
}

func gatewaysLostOnBoth(t *testing.T, seeds int64, fence bool) (two, none int) {
	t.Helper()
	for s := range seeds + 2 {
		if s >= seeds { // two in which the standby took the role in the moment of the cut
			s = []int64{787, 875}[s-seeds]
		}
		r := rand.New(rand.NewSource(s)) //nolint:gosec // a simulation
		w := newWorld(t, s, HoldOnFenceFailure, fence)
		w.run(12 * time.Second)
		lost0, lost1 := 2+r.Intn(3), 2+r.Intn(16)
		back0, back1, cut := lost0+2+r.Intn(24), lost1+2+r.Intn(14), lost1+r.Intn(8)
		for i := range 45 + 240 {
			if i == lost0 || i == back0 {
				w.nodes[0].gw = i == back0
			}
			if i == lost1 || i == back1 {
				w.nodes[1].gw = i == back1
			}
			if i == cut {
				w.cutAll(true)
			}
			w.chose = true // they are counted here
			w.run(worldTick)
		}
		switch a, b := w.nodes[0].vip.held, w.nodes[1].vip.held; {
		case a && b:
			if two++; two <= 2 {
				t.Logf("seed %d: lost %d %d, back %d %d, cut %d", s, lost0, lost1, back0, back1, cut)
			}
		case !a && !b:
			none++
		}
	}
	return two, none
}

// A planned stop of the active node, also right after the gateway of the standby went and came back: the standby takes the role, or fences the silent node.
func TestAPlannedStopLeavesOneActiveNodeWhateverTheGatewayOfTheStandbyDid(t *testing.T) {
	t.Parallel()                               // a simulation of its own: minutes on a slow machine
	for before := -4; before <= 24; before++ { // in ticks: how long before the stop the gateway came back (below 0: after it)
		for seed := range int64(4) {
			w := aPair(t, seed)
			a, b := w.nodes[0], w.nodes[1]
			b.gw = false
			w.run(5 * time.Second)
			if before >= 0 {
				b.gw = true
				w.run(time.Duration(before) * worldTick)
			}
			a.shutDown()
			if before < 0 {
				w.run(time.Duration(-before) * worldTick)
				b.gw = true
			}
			w.run(20 * time.Second)
			if a.on || !b.vip.held {
				w.fail("the gateway came back %d ticks before the stop: node 2 is %s", before, roleName(b.n.State().Role))
			}
			if before >= 0 && w.orders != 0 {
				t.Errorf("%d ticks before the stop: the node that handed over was fenced", before)
			}
		}
	}
}
