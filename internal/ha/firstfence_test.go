// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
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
	was  bool
	kept int
	err  error
}

func (f *fakeActive) WasActive() bool      { return f.was }
func (f *fakeActive) Keep(time.Time) error { f.kept++; return f.err }

// Right after a start the higher id leaves the lower one the time that a whole fence can take, so that the two do not power each other off.
func TestNodeTwoLeavesNodeOneTheTimeOfAWholeFence(t *testing.T) {
	long := 2*simDead + fenceTotalTime
	b := &bmc{on: true}
	r := handNode(t, 2, true, b)
	r.run(long - time.Second)
	if b.offs != 0 || r.n.State().Role != Standby {
		t.Fatalf("%d power offs before %v had passed", b.offs, long)
	}
	if d := r.detail("ha.peer.lost"); !strings.Contains(d, "waits 51s after its start") {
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
		if said := strings.Contains(strings.Join(w.log, "\n"), "waits 51s after its start"); said != c.machine {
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
	must(t, os.Remove(p))
	must(t, OpenActiveNote(p, "", now).Keep(now)) // no id of the start: nothing is written that could be believed later
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Error(err)
	}
}

// The power of the site comes back, the two nodes start in the same moments and do not hear each other, and a power off takes effect only after a while.
func TestAfterAPowerFailureTheTwoNodesDoNotPowerEachOtherOff(t *testing.T) {
	outcome := func(seed int64, old bool) (on, active int) {
		w := newWorld(t, seed, HoldOnFenceFailure, true)
		w.run(10 * time.Second) // the pair forms
		w.cut = [2][2]bool{{true, true}, {true, true}}
		for _, x := range w.nodes {
			x.powerOff()
		}
		w.run(20 * time.Second)
		first := w.rng.Intn(2)
		apart := time.Duration(w.rng.Intn(int(simDead/worldTick))) * worldTick
		start := func(x *worldNode) {
			x.slow = time.Duration(w.rng.Int63n(int64(fenceTotalTime)))
			x.on = true
			x.boot()
			if old {
				x.n.fenceTakes = time.Nanosecond
			}
		}
		start(w.nodes[first])
		w.run(apart)
		start(w.nodes[1-first])
		w.run(3 * time.Minute)
		for _, x := range w.nodes {
			if x.on {
				on++
			}
			if x.vip.held {
				active++
			}
		}
		if !old && (on != 1 || active != 1) {
			w.fail("seed %d: %d nodes on, %d active", seed, on, active)
		}
		return on, active
	}
	none := 0
	for seed := int64(1); seed <= 60; seed++ {
		outcome(seed, false)
		if on, _ := outcome(seed, true); on == 0 {
			none++
		}
	}
	if t.Logf("without the longer wait no node was left in %d of 60 runs", none); none < 10 {
		t.Error("the simulation does not show what the wait is for")
	}
}
