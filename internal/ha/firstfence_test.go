// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// simDead is the dead time of the nodes of these tests.
const simDead = 3 * time.Second

type fakeActive struct {
	was     bool
	kept    int
	cleared int
	err     error
}

func (f *fakeActive) WasActive() bool      { return f.was }
func (f *fakeActive) Keep(time.Time) error { f.kept++; return f.err }
func (f *fakeActive) Clear() error         { f.cleared++; return f.err }

// Right after a start the higher id leaves the lower one the time that a whole fence can take, so that the two do not power each other off.
func TestNodeTwoLeavesNodeOneTheTimeOfAWholeFence(t *testing.T) {
	long := 2*simDead + fenceTotalTime
	b := &bmc{on: true}
	r := handNode(t, 2, true, b)
	r.run(long - time.Second)
	if b.offs != 0 || r.n.State().Role != Standby {
		t.Fatalf("%d power offs before %v had passed", b.offs, long)
	}
	if d := r.detail("ha.peer.lost"); !strings.Contains(d, "waits until its gateway has answered for 51s") {
		t.Errorf("the alarm does not say what the node waits for: %q", d)
	}
	if tk := r.n.Pair().Takeover; tk == nil || tk.State != "offered" {
		t.Errorf("a person who knows better is not offered the takeover: %+v", tk)
	}
	r.run(3 * time.Second)
	if b.offs != 1 || r.n.State().Role != Active {
		t.Errorf("%d power offs, %v after the wait", b.offs, r.n.State().Role)
	}
}

// Only the service of node 2 starts again. With node 1 alive nothing waits; with node 1 dead a node that was active takes the role back soon, and after a start of the
// machine it waits.
func TestAStartOfTheServiceAloneOfNodeTwo(t *testing.T) {
	for _, c := range []struct {
		name          string
		dead, machine bool
		within        time.Duration
	}{
		{"node 1 is dead", true, false, 2*simDead + time.Second},
		{"node 1 is dead and the machine started too", true, true, 2*simDead + fenceTotalTime + time.Second},
	} {
		w := newWorld(t, 3, HoldOnFenceFailure, true)
		w.run(10 * time.Second)
		a, b := w.nodes[0], w.nodes[1]
		a.powerOff()
		w.run(10 * time.Second)
		if !b.vip.held {
			t.Fatal("node 2 did not take over")
		}
		if c.machine {
			b.powerOff()
			b.on = true
		}
		w.log = nil
		b.boot()
		b.vip.held = false
		w.run(c.within - 2*time.Second)
		if b.vip.held {
			t.Errorf("%s: too soon", c.name)
		}
		w.run(2 * time.Second)
		if !b.vip.held {
			t.Errorf("%s: not active after %v", c.name, c.within)
		}
		if said := strings.Contains(strings.Join(w.log, "\n"), "waits until its gateway has answered for 51s"); said != c.machine {
			t.Errorf("%s: in the log: %v", c.name, said)
		}
	}
	w := newWorld(t, 3, HoldOnFenceFailure, true)
	w.run(10 * time.Second)
	w.nodes[1].boot()
	w.run(2 * time.Second)
	if !w.nodes[1].n.peerHeard {
		t.Fatal("node 1 is not heard")
	}
	w.nodes[0].powerOff()
	w.run(5 * time.Second)
	if !w.nodes[1].vip.held {
		t.Error("a failure soon after the service of node 2 started waits")
	}
}

func TestWhatDoesNotWaitForTheTimeOfAFence(t *testing.T) {
	soon := 2*simDead + time.Second
	t.Run("node 1", func(t *testing.T) {
		r := handNode(t, 1, true, &bmc{on: true})
		r.run(simDead + time.Second)
		if r.n.State().Role != Active {
			t.Error(r.n.State())
		}
	})
	t.Run("a pair with no fence", func(t *testing.T) {
		r := handNode(t, 2, true, nil)
		r.n.Policy = PromoteOnFenceFailure
		r.run(soon)
		if r.n.State().Role != Active {
			t.Error(r.n.State())
		}
	})
	t.Run("a peer that was heard and dies", func(t *testing.T) {
		b := &bmc{on: true}
		r := handNode(t, 2, true, b)
		p := seenStandby()
		p.Role, p.Term = Active, 3
		r.peers.p = p
		r.run(4 * time.Second)
		r.peers.p = Peer{}
		r.run(2 * time.Second)
		if b.offs != 1 || r.n.State().Role != Active {
			t.Errorf("%d %v", b.offs, r.n.State())
		}
	})
	t.Run("a person takes over", func(t *testing.T) {
		b := &bmc{on: true}
		r := handNode(t, 2, true, b)
		r.run(5 * time.Second)
		must(t, r.n.RequestTakeover())
		r.run(5 * time.Second)
		if b.offs != 1 || r.n.State().Role != Active {
			t.Errorf("%d %v", b.offs, r.n.State())
		}
	})
	t.Run("only the service was started again, and it was active", func(t *testing.T) {
		b := &bmc{}
		r := handNode(t, 2, true, b)
		r.n.wasActive, r.n.Recent = true, &fakeActive{was: true}
		r.run(soon)
		if b.offs != 1 || r.n.State().Role != Active {
			t.Errorf("%d %v", b.offs, r.n.State())
		}
	})
}

// A power off that a person asked for in the wait fails: the alarms stand until the node tries by itself, and it does so only after the wait.
func TestAFailedFenceInTheWaitIsNotTriedAgainBeforeItsEnd(t *testing.T) {
	b := &bmc{on: true, stuck: true}
	r := handNode(t, 2, true, b)
	r.run(4 * time.Second)
	must(t, r.n.RequestTakeover())
	r.run(5 * time.Second)
	if b.offs != 1 {
		t.Fatalf("%d", b.offs)
	}
	for r.now.Sub(r.n.start) < 2*simDead+fenceTotalTime-time.Second {
		_ = r.step(time.Second)
		if b.offs != 1 || !r.al.has("ha.fence.hold") || !r.al.has("ha.fence.failed") {
			t.Fatalf("after %v: %d orders, %+v", r.now.Sub(r.n.start), b.offs, r.al.conds)
		}
	}
	b.stuck = false
	r.run(time.Minute)
	if r.n.State().Role != Active {
		t.Error(r.n.State())
	}
}

func TestOnlyTheActiveNodeNotesThatItIsActive(t *testing.T) {
	r := handNode(t, 1, true, &bmc{on: true})
	f := &fakeActive{err: errors.New("disk full")}
	r.n.Recent = f
	r.gw = false
	r.run(time.Minute)
	if f.kept != 0 {
		t.Fatal("a standby wrote it")
	}
	r.gw = true
	r.run(20 * time.Second)
	if r.n.State().Role != Active || f.kept < 5 {
		t.Errorf("%v, kept %d", r.n.State().Role, f.kept)
	}
	if n := strings.Count(strings.Join(r.logs, "\n"), "disk full"); n != 1 {
		t.Errorf("the failure is in the log %d times", n)
	}
}

func TestTheNoteOfTheActiveNode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	must(t, os.Mkdir(dir, 0o755)) //nolint:gosec // as the folder in /run is
	p := filepath.Join(dir, "last-active")
	now := time.Unix(1_800_000_000, 0)
	if OpenActiveNote(p, "boot-a", now).WasActive() {
		t.Error("no file")
	}
	must(t, OpenActiveNote(p, "boot-a", now).Keep(now))
	for _, c := range []struct {
		name string
		boot string
		at   time.Duration
		want bool
	}{
		{"the service comes back at once", "boot-a", 3 * time.Second, true},
		{"at the end of the time", "boot-a", activeNoteFor, true},
		{"long after", "boot-a", activeNoteFor + time.Second, false},
		{"the clock went back", "boot-a", -time.Second, false},
		{"the machine was started", "boot-b", 3 * time.Second, false},
		{"it is not known which start of the machine this is", "", 3 * time.Second, false},
	} {
		if got := OpenActiveNote(p, c.boot, now.Add(c.at)).WasActive(); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	for _, bad := range []string{"", "active-v1", "active-v1 boot-a", "active-v1 boot-a x\n", "active-v1 boot-a 1800000000 more\n"} {
		must(t, os.WriteFile(p, []byte(bad), 0o600))
		if OpenActiveNote(p, "boot-a", now).WasActive() {
			t.Errorf("%q accepted", bad)
		}
	}
	n := OpenActiveNote(p, "boot-a", now)
	must(t, n.Keep(now))
	must(t, n.Clear())
	must(t, n.Clear()) // nothing there is fine
	if OpenActiveNote(p, "boot-a", now).WasActive() {
		t.Error("still there")
	}
	must(t, OpenActiveNote(p, "", now).Keep(now)) // no id of the start: nothing is written that could be believed later
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Error(err)
	}
}

// powerFailure is a site whose power comes back: both nodes start with cut paths.
type powerFailure struct {
	old       bool          // node 2 waits only for the two dead times, as before
	slow      time.Duration // the most that a power off takes to work
	from, to  time.Duration // how long after the one node the other starts
	node2     bool          // node 2 is the first (else either)
	gw        [2]time.Duration
	gwFlaps   bool
	mustLeave bool
}

func (c powerFailure) run(t *testing.T, seed int64) (on, active int) {
	t.Helper()
	w := newWorld(t, seed, HoldOnFenceFailure, true)
	w.run(10 * time.Second) // the pair forms
	w.cut = [2][2]bool{{true, true}, {true, true}}
	for _, x := range w.nodes {
		x.powerOff()
	}
	w.run(20 * time.Second)
	first := w.rng.Intn(2)
	if c.node2 {
		first = 1
	}
	at := [2]time.Duration{}
	at[1-first] = c.from + time.Duration(w.rng.Int63n(int64((c.to-c.from)/worldTick)+1))*worldTick
	t0 := w.now
	for w.now.Sub(t0) < 6*time.Minute {
		el := w.now.Sub(t0)
		for i, x := range w.nodes {
			x.gw = el >= c.gw[i] && (!c.gwFlaps || el/time.Second%20 != 7)
			if el == at[i] {
				x.slow = time.Duration(w.rng.Int63n(int64(c.slow)))
				x.on = true
				x.boot()
				if c.old {
					x.n.fenceTakes = time.Nanosecond
				}
			}
		}
		w.tick()
	}
	for _, x := range w.nodes {
		if x.on {
			on++
		}
		if x.vip.held {
			active++
		}
	}
	if c.mustLeave && (on != 1 || active != 1) {
		w.fail("seed %d: %d nodes on, %d active", seed, on, active)
	}
	return on, active
}

// The two nodes start in the same moments and do not hear each other, and a power off takes effect only after a while.
func TestAfterAPowerFailureTheTwoNodesDoNotPowerEachOtherOff(t *testing.T) {
	t.Parallel() // a simulation of its own: minutes on a slow machine
	s := time.Second
	heard := fenceTotalTime - simDead // node 1 listens for the dead time first when its gateway was away, and its fence has less time left
	both := func(d time.Duration) [2]time.Duration { return [2]time.Duration{d, d} }
	for name, c := range map[string]powerFailure{
		"power off in 45 s at most, before":            {old: true, slow: fenceTotalTime, to: simDead - worldTick},
		"power off in 45 s at most":                    {slow: fenceTotalTime, to: simDead - worldTick, mustLeave: true},
		"power off in 5 s at most, before":             {old: true, slow: 5 * s, to: simDead - worldTick},
		"power off in 5 s at most":                     {slow: 5 * s, to: simDead - worldTick, mustLeave: true},
		"power off in 5 s at most, node 1 40 s later":  {slow: 5 * s, to: 40 * s, node2: true, mustLeave: true},
		"power off in 45 s at most, node 1 90 s later": {slow: fenceTotalTime, to: 90 * s, node2: true},
		"power off in 5 s at most, node 1 90 s later":  {slow: 5 * s, to: 90 * s, node2: true},
		"the gateway answers after 30 s":               {slow: heard, to: simDead - worldTick, gw: both(30 * s), mustLeave: true},
		"the gateway answers after 60 s":               {slow: heard, to: simDead - worldTick, gw: both(60 * s), mustLeave: true},
		"the gateway answers after 120 s":              {slow: heard, to: simDead - worldTick, gw: both(120 * s), mustLeave: true},
		"the gateway answers after 120 s, before":      {old: true, slow: fenceTotalTime, to: simDead - worldTick, gw: both(120 * s)},
		"the gateway of node 1 answers 60 s later":     {slow: fenceTotalTime, to: simDead - worldTick, gw: [2]time.Duration{90 * s, 30 * s}},
	} {
		t.Run(name, func(t *testing.T) {
			none, runs := 0, int64(40)
			for seed := int64(1); seed <= runs; seed++ {
				on, _ := c.run(t, seed)
				if on == 0 {
					none++
				}
			}
			if t.Logf("%s: no node left in %d of %d runs", name, none, runs); c.old && none == 0 {
				t.Error("the simulation does not show what the wait is for")
			}
		})
	}
}

// Each node alone, on a clock of its own: node 2 gives its order the time of a whole fence after node 1, however late the gateway is, and a gateway that comes and
// goes does not put it off for ever.
func TestTheWaitOfNodeTwoIsTheTimeInWhichTheGatewayAnswers(t *testing.T) {
	order := func(id int, answers func(el time.Duration) bool) time.Duration {
		b := &bmc{on: true}
		r := handNode(t, id, true, b)
		start := r.now
		r.n.Listen = func(_ context.Context, d time.Duration) { r.now = r.now.Add(d) }
		for range 4000 {
			el := r.now.Sub(start)
			r.gw = answers(el)
			if _ = r.step(250 * time.Millisecond); b.offs != 0 {
				return r.now.Sub(start)
			}
		}
		t.Fatalf("node %d never gave the order", id)
		return 0
	}
	const s = time.Second
	after := func(at time.Duration) func(time.Duration) bool {
		return func(el time.Duration) bool { return el >= at }
	}
	for _, gwAt := range []time.Duration{0, 30 * time.Second, 45 * time.Second, time.Minute, 2 * time.Minute, 10 * time.Minute} {
		if one, two := order(1, after(gwAt)), order(2, after(gwAt)); two-one < fenceTotalTime-simDead { // the time in which node 1 listens before its order is a part of its fence
			t.Errorf("gateway after %v: node 1 orders at %v, node 2 only %v later", gwAt, one, two-one)
		}
		flaps := func(el time.Duration) bool { return el >= gwAt && el/s%10 != 3 }
		if got, most := order(2, flaps), gwAt+2*simDead+fenceTotalTime+20*s; got > most {
			t.Errorf("gateway after %v that comes and goes: node 2 orders at %v, later than %v", gwAt, got, most)
		}
	}
	// it answers for a second and goes away again: that second does not use up the wait
	for _, gone := range []time.Duration{20 * s, 45 * s, 2 * time.Minute, 5 * time.Minute} {
		blink := func(el time.Duration) bool { return el < s || el >= s+gone }
		if one, two := order(1, blink), order(2, blink); two-one < fenceTotalTime-simDead {
			t.Errorf("gateway away for %v after a second: node 1 orders at %v, node 2 only %v later", gone, one, two-one)
		}
	}
	// it answers half of the time, for longer than the dead time each time: twice the wait, and not for ever
	half := func(el time.Duration) bool { return el/s%20 < 10 }
	if got, most := order(2, half), 2*(2*simDead+fenceTotalTime)+30*s; got > most {
		t.Errorf("a gateway that answers half of the time: node 2 orders at %v, later than %v", got, most)
	}
}

// A takeover by hand in the wait ends with a controller that says "on". What the site chose for a failed fence is for the end of the wait, after one more try.
func TestATakeoverInTheWaitThatTheControllerEndsDoesNotEndTheWait(t *testing.T) {
	for _, works := range []bool{false, true} {
		b := &bmc{on: true, stuck: true}
		r := handNode(t, 2, true, b)
		r.n.Policy = PromoteOnFenceFailure
		r.run(5 * time.Second)
		must(t, r.n.RequestTakeover())
		r.run(5 * time.Second)
		if tk := r.n.Pair().Takeover; b.offs != 1 || tk == nil || tk.State != "failed" {
			t.Fatalf("%d orders, %+v", b.offs, tk)
		}
		for r.now.Sub(r.n.start) < 2*simDead+fenceTotalTime-time.Second {
			_ = r.step(time.Second)
			if r.vip.held || b.offs != 1 || !r.al.has("ha.fence.failed") {
				t.Fatalf("%v after the start: active %v, %d orders, %+v", r.now.Sub(r.n.start), r.vip.held, b.offs, r.al.conds)
			}
		}
		b.stuck = !works
		r.run(5 * time.Second)
		if !r.vip.held || b.offs != 2 {
			t.Errorf("after the wait: active %v, %d orders", r.vip.held, b.offs)
		}
		if d := r.detail("ha.failover"); strings.Contains(d, "the site chose") == works {
			t.Errorf("%q", d)
		}
	}
}

// The note goes when the role is given up, so that a restart as the standby is not taken for one of the active node.
func TestTheNoteGoesWithTheRole(t *testing.T) {
	r := handNode(t, 1, true, nil)
	f := &fakeActive{}
	r.n.Recent = f
	r.peers.p = seenStandby()
	r.run(switchCooldown + 10*time.Second)
	if r.n.State().Role != Active || f.cleared != 0 {
		t.Fatalf("%v, %d", r.n.State(), f.cleared)
	}
	must(t, r.n.RequestSwitchover())
	r.run(2 * time.Second)
	if r.n.State().Role != Standby || f.cleared != 1 {
		t.Errorf("%v, %d", r.n.State(), f.cleared)
	}
	// a stop is no end of the role by itself: the service may come back in a moment, with the peer dead. It is one when the peer has taken over
	r = handNode(t, 1, true, &bmc{on: true})
	f = &fakeActive{}
	r.n.Recent = f
	r.run(10 * time.Second)
	must(t, r.n.Stop(context.Background()))
	if f.cleared != 0 || f.kept == 0 {
		t.Errorf("cleared %d, kept %d", f.cleared, f.kept)
	}
}
