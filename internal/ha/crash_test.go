// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// What a restart takes besides RestartSec, measured on the lab (EL9, systemd 252): systemd fires the timer up to 250 ms late, and from there to the first heartbeat
// it was 0.26 s (the condition of the unit, the start, the epoch, the release of the addresses).
const (
	timerLate = 250 * time.Millisecond
	startTook = 350 * time.Millisecond
)

func unitRestart(t *testing.T) time.Duration {
	t.Helper()
	b, err := os.ReadFile("../../packaging/sbc/osbc-ha.service")
	must(t, err)
	m := regexp.MustCompile(`(?m)^RestartSec=(\S+)$`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no RestartSec")
	}
	d, err := time.ParseDuration(string(m[1]))
	must(t, err)
	return d
}

// The dead time of the peer runs from a heartbeat it sent up to two intervals before the crash, and the new process has proved a round trip up to two intervals after
// its first heartbeat. The start must fit between the two.
func TestAServiceThatCrashedIsBackBeforeItsPeerCallsItDead(t *testing.T) {
	away := unitRestart(t) + timerLate + startTook
	h := config.HA{}
	beat, dead := time.Duration(h.Heartbeat())*time.Millisecond, time.Duration(h.Dead())*time.Millisecond
	if room := dead - 4*beat; away > room {
		t.Errorf("a restart takes %v, and the default dead time leaves %v", away, room)
	}
	for less, want := range []int{0, 1} { // the warning of the configuration goes by the same time
		h.DeadMS = int((4*beat + away).Milliseconds()) - less
		if got := len((config.Config{HA: &h}).Warnings()); got != want {
			t.Errorf("a dead time that leaves %v less %d ms: %d warnings", away, less, got)
		}
	}
	if want := "`dead_ms` less four times `heartbeat_ms` is 800 or more"; away != 800*time.Millisecond {
		t.Errorf("a restart takes %v: change what docs/CONFIG.md says (%q)", away, want)
	} else if b, err := os.ReadFile("../../docs/CONFIG.md"); err != nil || !strings.Contains(string(b), want) {
		t.Errorf("docs/CONFIG.md does not say %q: %v", want, err)
	}
}

// crashSim is two real nodes on a clock of 10 ms, whose heartbeats, steps and starts have a phase of their own.
type crashSim struct {
	t      *testing.T
	now    time.Time
	epoch  uint64
	beat   time.Duration
	dead   time.Duration
	fence  bool
	policy FencePolicy
	x      [2]*crashNode
	orders int
	gap    time.Duration // how long nobody had the addresses, the longest
	none   time.Duration
	both   time.Duration
	most   time.Duration // the longest time in which two had the role
	cut    [2]bool       // a path
	notes  bool          // the services have the real note of their crashes, and wait in a loop as osbc-ha does
	noBMC  [2]bool       // the controller of the node does not answer
}

type crashNode struct {
	id           int
	up, crashed  bool
	n            *Node
	tr           *Tracker
	vip          *fakeVIP
	log          []string
	beatAt, step time.Time
	backAt       time.Time
	path         string
	addr         int // the address of the link
	boot         int // the starts of the machine
	noGW         bool
	waited       bool
	starts       int
	al           *fakeAlarms
}

func (x *crashNode) crashes() string { return filepath.Join(filepath.Dir(x.path), "crashes") }

type simNote struct{ was bool }

func (s simNote) Crashed() bool { return s.was }
func (s simNote) Times() []time.Time {
	return nil
}
func (s simNote) Clean() error         { return nil }
func (s simNote) Why() string          { return "" }
func (s simNote) PeerLeads(bool) error { return nil }

func newCrashSim(t *testing.T, beat, dead time.Duration, fence bool, policy FencePolicy) *crashSim {
	t.Helper()
	s := &crashSim{t: t, now: time.Unix(1_800_000_000, 0), epoch: 10, beat: beat, dead: dead, fence: fence, policy: policy}
	for i := range s.x {
		s.x[i] = &crashNode{id: i + 1, path: filepath.Join(t.TempDir(), "peer-heard")}
		s.x[i].vip = &fakeVIP{log: &s.x[i].log}
		must(t, os.Chmod(filepath.Dir(s.x[i].path), 0o700)) //nolint:gosec // a folder
	}
	for _, x := range s.x {
		s.start(x)
	}
	return s
}

func (s *crashSim) start(x *crashNode) {
	s.epoch++
	tr, err := NewTracker(x.id, key, s.epoch, s.dead)
	must(s.t, err)
	x.tr, x.al = tr, &fakeAlarms{}
	rt := onAddresses(fmt.Sprintf("10.0.0.%d", x.id+2*x.addr), fmt.Sprintf("10.0.0.%d", 3-x.id+2*x.addr), fmt.Sprintf("10.1.0.%d", x.id), fmt.Sprintf("10.1.0.%d", 3-x.id))
	rt.NodeID = x.id
	x.n = &Node{ID: x.id, PeerID: 3 - x.id, Peers: tr, VIP: x.vip, Alarms: x.al, Dead: s.dead, HoldDownFor: s.dead, Policy: s.policy,
		Gateway: func(context.Context) bool { return !x.noGW }, Now: func() time.Time { return s.now }, Crashes: simNote{x.crashed}}
	if s.fence {
		rt.Fence = &RuntimeFence{SystemUUID: testUUID}
		x.n.Fence = func(ctx context.Context) error {
			o := s.x[2-x.id]
			switch {
			case s.noBMC[o.id-1]:
				return errors.New("no answer")
			case askOnly(ctx) && (o.up || !o.backAt.IsZero()):
				return errPeerOn
			case askOnly(ctx):
				return nil
			}
			if err := beforePowerOff(ctx); err != nil {
				return err
			}
			s.orders++
			o.up, o.backAt, o.vip.held, o.boot = false, time.Time{}, false, o.boot+1
			return nil
		}
	}
	x.n.Memory = OpenPairRecord(x.path, key, rt)
	x.n.Off = simOff(x.path, x.boot, key, rt, x.crashed, func() time.Time { return s.now })
	if s.notes {
		x.n.Crashes = OpenCrashNote(x.crashes(), "boot-a", s.now)
	}
	must(s.t, x.n.Start(context.Background()))
	x.waited, x.starts = false, x.starts+1
	x.up, x.beatAt, x.step = true, s.now, s.now.Add(s.beat) // the first heartbeat at once, the first step after a tick
}

// simOffNote is the real note of a node, but what it keeps goes to the file only when the next process starts. A simulation keeps it many thousand times, and there /run is a
// disk.
type simOffNote struct {
	*OffNote
	how   string        // empty: nothing waits for the file
	at    time.Duration // when that was so
	clock *simClock
	now   func() time.Time
	there bool // the file
}

var simOffs sync.Map // the last note of a path

// simClock is how long the machine of a simulation runs.
type simClock struct{ up time.Duration }

func (c *simClock) read() (time.Duration, error) { return c.up, nil }

func (o *simOffNote) Keep(how string) error {
	o.how, o.at = how, o.now().Sub(time.Unix(1_800_000_000, 0))
	return nil
}

func (o *simOffNote) Clear() error {
	if o.how = ""; !o.there {
		return nil
	}
	o.there = false
	return o.OffNote.Clear()
}

func (o *simOffNote) End() error {
	o.how = ""
	return o.OffNote.End()
}

// simOff is the note beside the record of a node.
func simOff(record string, boot int, k []byte, rt Runtime, crashed bool, now func() time.Time) *simOffNote {
	path := filepath.Join(filepath.Dir(record), "peer-off")
	if b, ok := simOffs.Load(path); ok {
		if o := b.(*simOffNote); o.how != "" {
			o.clock.up = o.at
			_ = o.OffNote.Keep(o.how) // nothing after its End
		}
	}
	c := &simClock{up: now().Sub(time.Unix(1_800_000_000, 0))}
	o := &simOffNote{OffNote: OpenOffNote(path, fmt.Sprint("boot-", boot), k, rt, crashed, c.read), clock: c, now: now}
	_, err := os.Stat(path)
	o.there = err == nil
	simOffs.Store(path, o)
	return o
}

// crash ends the process without a word: its addresses stay on until the next one starts.
func (s *crashSim) crash(x *crashNode, back time.Duration) {
	x.up, x.crashed, x.backAt = false, true, s.now.Add(back)
}

func (s *crashSim) run(d time.Duration) {
	const step = 10 * time.Millisecond
	for end := s.now.Add(d); s.now.Before(end); {
		s.now = s.now.Add(step)
		for _, x := range s.x {
			o := s.x[2-x.id]
			if !x.up {
				if !x.backAt.IsZero() && !s.now.Before(x.backAt) {
					if d := crashWait(x.crashes(), "boot-a", s.now); s.notes && d > 0 && !x.waited {
						x.waited, x.backAt = true, x.backAt.Add(d)
						continue
					}
					s.start(x)
				} else {
					continue
				}
			}
			if !s.now.Before(x.beatAt) {
				x.beatAt = x.beatAt.Add(s.beat)
				for _, p := range []Path{PathLink, PathSecond} {
					m := x.tr.BuildFor(p, x.n.State(), s.now)
					if o.up && !s.cut[p] && (p == PathSecond || x.addr == o.addr) {
						_ = o.tr.Receive(p, m, s.now)
					}
				}
			}
			if !s.now.Before(x.step) {
				x.step = x.step.Add(s.beat)
				_ = x.n.Step(context.Background())
			}
		}
		a, b := s.x[0].vip.held, s.x[1].vip.held
		if s.none += step; a || b {
			s.none = 0
		}
		if s.both += step; !a || !b {
			s.both = 0
		}
		s.gap, s.most = max(s.gap, s.none), max(s.most, s.both)
	}
}

// lead brings the pair up with the node active, and phases of its own.
func (s *crashSim) lead(active int, phase time.Duration) {
	s.run(10 * s.dead)
	if active == 2 {
		s.crash(s.x[0], 2*s.beat)
		s.x[0].crashed = true
		s.run(10 * s.dead)
	}
	if s.x[active-1].n.State().Role != Active || !s.x[2-active].n.formed {
		s.t.Fatalf("node %d does not lead: %+v %+v", active, s.x[0].n.State(), s.x[1].n.State())
	}
	s.x[0].beatAt, s.x[1].step = s.x[0].beatAt.Add(phase), s.x[1].step.Add(phase*3/4)
	s.run(4 * s.beat)
	s.orders, s.gap, s.most = 0, 0, 0
	s.x[0].crashed, s.x[1].crashed = false, false
}

// One crash at each moment of the interval, on either node, with and without a new address of the link waiting for the start: nobody is powered off, there are never two
// active nodes, and one is active soon.
func TestACrashIsNotAFence(t *testing.T) {
	t.Parallel()
	every, worst := 100*time.Millisecond, time.Duration(0)
	if testing.Short() {
		every = 170 * time.Millisecond
	}
	away := unitRestart(t) + timerLate + startTook
	for _, fence := range []bool{true, false} {
		for _, policy := range []FencePolicy{HoldOnFenceFailure, PromoteOnFenceFailure} {
			for _, active := range []int{1, 2} {
				for _, who := range []int{1, 2} {
					for _, moves := range []bool{false, true} {
						for at := time.Duration(0); at < 500*time.Millisecond; at += every {
							for _, phase := range []time.Duration{0, 170 * time.Millisecond, 330 * time.Millisecond} {
								s := newCrashSim(t, 500*time.Millisecond, 3*time.Second, fence, policy)
								s.lead(active, phase)
								s.run(at)
								if moves {
									s.x[who-1].addr = 1
								}
								s.crash(s.x[who-1], away)
								s.run(12 * time.Second)
								one := (s.x[0].n.State().Role == Active) != (s.x[1].n.State().Role == Active)
								// the addresses of a process that crashed stay on until the next one starts, which takes them off first
								if limit := 2 * time.Second; s.orders != 0 || s.most != 0 || !one || s.gap > limit || who != active && s.gap != 0 {
									t.Fatalf("fence %v %v, node %d active, node %d crashes at %v (phase %v, moves %v): %d orders, both for %v, nobody for %v, one active: %v",
										fence, policy, active, who, at, phase, moves, s.orders, s.most, s.gap, one)
								}
								worst = max(worst, s.gap)
							}
						}
					}
				}
			}
		}
	}
	t.Logf("nobody had the addresses for %v at most", worst)
}

// With the shortest times the configuration allows a restart takes longer than the peer waits: it may be powered off, and the rules hold.
func TestACrashWithTheShortestTimes(t *testing.T) {
	t.Parallel()
	away, orders := unitRestart(t)+timerLate+startTook, 0
	for _, active := range []int{1, 2} {
		for at := time.Duration(0); at < 100*time.Millisecond; at += 10 * time.Millisecond {
			s := newCrashSim(t, config.MinHeartbeatMS*time.Millisecond, 5*config.MinHeartbeatMS*time.Millisecond+DeadMargin, true, HoldOnFenceFailure)
			s.lead(active, 30*time.Millisecond)
			s.run(at)
			s.crash(s.x[active-1], away)
			s.run(30 * time.Second)
			if one := s.x[0].vip.held != s.x[1].vip.held; !one || s.most != 0 || s.gap > 2*time.Second {
				t.Fatalf("node %d crashes at %v: both for %v, nobody for %v, one active: %v", active, at, s.most, s.gap, one)
			}
			orders += s.orders
		}
	}
	if orders == 0 {
		t.Error("no power off: docs/HA-REPLICATION.md says that there may be one")
	}
}

// A service that crashes again and again, whatever time it lives in between: the other node has the role in a bounded time and keeps it.
func TestACrashLoopOfTheActiveNodeEndsWithTheOtherOneActive(t *testing.T) {
	t.Parallel()
	away, worst, orders := unitRestart(t)+timerLate+startTook, time.Duration(0), 0
	for _, active := range []int{1, 2} {
		for lives := 50 * time.Millisecond; lives < 8*time.Second; lives += max(50*time.Millisecond, lives/5) {
			for _, phase := range []time.Duration{0, 170 * time.Millisecond, 330 * time.Millisecond} {
				s := newCrashSim(t, 500*time.Millisecond, 3*time.Second, true, HoldOnFenceFailure)
				s.lead(active, phase)
				x, o := s.x[active-1], s.x[2-active]
				for end := s.now.Add(time.Minute); s.now.Before(end) && s.orders == 0; {
					s.crash(x, away)
					s.run(away + lives)
				}
				s.run(time.Second)
				if o.n.State().Role != Active || s.gap > 3*time.Second || s.most != 0 {
					t.Fatalf("node %d lives for %v (phase %v): the other one is %s, nobody for %v, both for %v, %d orders", active, lives, phase, roleName(o.n.State().Role), s.gap, s.most, s.orders)
				}
				worst, orders = max(worst, s.gap), orders+s.orders
			}
		}
	}
	t.Logf("nobody had the addresses for %v at most, %d power offs", worst, orders)
	// on the standby nothing happens to the role
	for lives := 100 * time.Millisecond; lives < 5*time.Second; lives *= 2 {
		s := newCrashSim(t, 500*time.Millisecond, 3*time.Second, true, HoldOnFenceFailure)
		s.lead(2, 0)
		for range 20 {
			s.crash(s.x[0], away)
			s.run(away + lives)
		}
		if s.x[1].n.State().Role != Active || s.gap != 0 || s.orders != 0 {
			t.Fatalf("the standby lives for %v: %+v, nobody for %v, %d orders", lives, s.x[1].n.State(), s.gap, s.orders)
		}
	}
}

// A crash loop of the standby is slowed down after ten crashes, because each start writes to the journal. It has no part in the calls: the active node keeps the role, and
// when it dies the standby, which has stopped crashing, takes over as fast as without that.
func TestALoopOfTheStandbyIsSlowedDown(t *testing.T) {
	t.Parallel()
	away := unitRestart(t) + timerLate + startTook
	for _, id := range []int{1, 2} {
		for _, lives := range []time.Duration{50 * time.Millisecond, time.Second, 4 * time.Second} {
			s := newCrashSim(t, 500*time.Millisecond, 3*time.Second, true, HoldOnFenceFailure)
			s.lead(3-id, 170*time.Millisecond)
			s.notes = true
			x, o := s.x[id-1], s.x[2-id]
			s.crash(x, away) // it hears the active node once, with its note
			s.run(5 * time.Second)
			x.starts = 0
			loop := func(d time.Duration) {
				for end := s.now.Add(d); s.now.Before(end); {
					s.crash(x, away)
					for !x.up {
						s.run(10 * time.Millisecond)
					}
					s.run(lives)
				}
			}
			loop(time.Minute)
			if fast, slow := int(time.Minute/(away+lives)), 9+int(time.Minute/(away+lives+crashLoopWait)); x.starts > slow+2 || fast < slow && x.starts < fast {
				t.Errorf("node %d lives for %v: %d starts in a minute, %d with no wait, %d expected", id, lives, x.starts, fast, slow)
			}
			if o.n.State().Role != Active || s.gap != 0 || s.orders != 0 || s.most != 0 {
				t.Fatalf("node %d lives for %v: the other one is %+v, nobody for %v, %d orders", id, lives, o.n.State(), s.gap, s.orders)
			}
			s.run(20 * time.Second)
			o.up, o.vip.held = false, false
			s.run(15 * time.Second)
			if !x.vip.held {
				t.Errorf("node %d lives for %v: it does not take over after the loop", id, lives)
			}
		}
	}
}

// Only a standby whose peer is the active node waits.
func TestWhoWaitsInALoop(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	for name, c := range map[string]struct {
		crashes int
		do      func(r *rig)
		stopped bool
		want    time.Duration
	}{
		"the peer is active":      {crashes: 10, want: crashLoopWait},
		"not so many crashes":     {crashes: 9},
		"the last one was a stop": {crashes: 12, stopped: true},
		"the peer is a standby now": {crashes: 10, do: func(r *rig) {
			r.peers.p = seenStandby()
			r.peers.p.HandedOver = false
			r.gw = false
			_ = r.step(time.Second)
		}},
		"the peer is silent now":        {crashes: 10, do: func(r *rig) { r.peers.p = Peer{}; _ = r.step(5 * time.Second) }},
		"not heard yet, and before yes": {crashes: 10, do: func(r *rig) { r.peers.p = Peer{}; _ = r.step(500 * time.Millisecond) }, want: crashLoopWait},
	} {
		dir := t.TempDir()
		must(t, os.Chmod(dir, 0o700)) //nolint:gosec // a folder
		path := filepath.Join(dir, "crashes")
		active := seenStandby()
		active.Role, active.Term = Active, 3
		_ = OpenCrashNote(path, "boot-a", at)
		for i := 1; i < c.crashes; i++ { // the last one is the one that the wait finds
			at := at.Add(time.Duration(i) * time.Second)
			r := crashedRig(t, 2, OpenCrashNote(path, "boot-a", at), active)
			_ = r.step(500 * time.Millisecond)
			if i == c.crashes-1 {
				if c.do != nil {
					r = crashedRig(t, 2, OpenCrashNote(path, "boot-a", at), Peer{}) // another process
					c.do(r)
				}
				if c.stopped {
					must(t, r.n.Crashes.Clean())
					must(t, r.n.Crashes.PeerLeads(false)) // a step that ends after that
					if s := noteFile(t, dir); !strings.HasPrefix(s, "crashes-v1 boot-a ended peer-active ") {
						t.Errorf("%s: %q", name, s)
					}
				}
			}
		}
		if got := crashWait(path, "boot-a", at.Add(time.Minute)); got != c.want {
			t.Errorf("%s: waits %v, not %v (%q)", name, got, c.want, noteFile(t, dir))
		}
		if got := crashWait(path, "boot-b", at.Add(time.Minute)); got != 0 {
			t.Errorf("%s: after a start of the machine it waits %v", name, got)
		}
		if got := crashWait(path, "boot-a", at.Add(time.Hour)); got != 0 {
			t.Errorf("%s: an hour later it waits %v", name, got)
		}
	}
}

// crashedRig is a rig whose service before this one left the note.
func crashedRig(t *testing.T, id int, c CrashMemory, p Peer) *rig {
	t.Helper()
	r := newRig(t, id)
	r.n.started, r.n.Crashes, r.peers.p = false, c, p
	must(t, r.n.Start(context.Background()))
	return r
}

// The word of node 1 that it hands over may be believed for a dead time after it was said. Both paths go around the end of its wait, while node 2 could not take the
// role before: when node 1 takes it, node 2 must not be able to act on that word any more.
func TestTheWordOfANodeThatCrashedEndsBeforeItTakesTheRole(t *testing.T) {
	r := crashedRig(t, 1, simNote{true}, seenStandby())
	var said time.Time
	for r.n.State().Role != Active {
		if r.n.State().HandedOver {
			said = r.now
		}
		if _ = r.step(250 * time.Millisecond); r.now.Sub(r.n.start) > time.Minute {
			t.Fatal("it never takes the role")
		}
	}
	if d := r.now.Sub(said); d < r.n.Dead {
		t.Errorf("active %v after it said that the other one may have the role", d)
	}
}

// Node 1 that crashed leaves the role to a node 2 that can have it, and takes it when that does not: it is quiesced, has no gateway, or cannot take the addresses.
func TestANodeThatCrashedLeavesTheRoleToItsPeer(t *testing.T) {
	r := crashedRig(t, 1, simNote{true}, seenStandby())
	if !r.n.State().HandedOver {
		t.Error("it does not say that the other node may have the role")
	}
	for r.now.Sub(r.n.start) < 3*r.n.Dead-time.Second {
		if _ = r.step(time.Second); r.n.State().Role == Active {
			t.Fatalf("active after %v: the other one may be taking the role", r.now.Sub(r.n.start))
		}
	}
	_ = r.step(time.Second)
	if _ = r.step(time.Second); r.n.State().Role != Active || r.n.State().HandedOver {
		t.Errorf("the peer did not take the role, and nobody has it: %+v", r.n.State())
	}
	for name, change := range map[string]func(*Peer){"no gateway": func(p *Peer) { p.Gateway = false }, "quiesced": func(p *Peer) { p.HandedOver = true }} {
		p := seenStandby()
		change(&p)
		r := crashedRig(t, 1, simNote{true}, p)
		_ = r.step(r.n.Dead)
		if r.n.State().Role != Active {
			t.Errorf("%s: %+v", name, r.n.State())
		}
	}
	for id, was := range map[int]bool{1: false, 2: true} { // a start after a stop, and node 2, which waits for node 1 anyway
		r := crashedRig(t, id, simNote{was}, seenStandby())
		if r.n.State().HandedOver {
			t.Errorf("node %d, crashed %v, gives the role away", id, was)
		}
	}
}

// A node 1 that crashed as the standby has no role to leave: once it has heard node 2 as the active node it does not say that it hands over, and it does not wait
// when node 2 gives the role up.
func TestANodeThatCrashedAsTheStandbyHasNothingToHandOver(t *testing.T) {
	p := seenStandby()
	p.Role, p.Term = Active, 4
	r := crashedRig(t, 1, simNote{true}, p)
	_ = r.step(500 * time.Millisecond)
	if r.n.State().HandedOver {
		t.Error("it says that it hands over a role that the other node has")
	}
	_ = r.step(r.n.Dead)
	r.peers.p = seenStandby()
	r.peers.p.HandedOver, r.peers.p.Term = true, 4
	if _ = r.step(500 * time.Millisecond); r.n.State().Role != Active || r.n.State().HandedOver {
		t.Errorf("node 2 hands over to it: %+v", r.n.State())
	}
}

// A switchover to node 1 at each moment after its service crashed as the standby: one node is active soon, and never two, also when both paths go in the moment in
// which node 1 takes the role. (Node 2 still takes a request in the first moments, on the word of the process before; node 1 is not ready, and node 2 takes the role back.)
func TestASwitchoverToAStandbyThatHasJustCrashed(t *testing.T) {
	t.Parallel()
	away, asked, done := unitRestart(t)+timerLate+startTook, 0, 0
	for _, phase := range []time.Duration{0, 170 * time.Millisecond, 330 * time.Millisecond} {
		for after := time.Duration(0); after < 8*time.Second; after += 310 * time.Millisecond {
			for _, cut := range []bool{false, true} {
				s := newCrashSim(t, 500*time.Millisecond, 3*time.Second, true, HoldOnFenceFailure)
				s.lead(2, phase)
				s.run(switchCooldown)
				s.crash(s.x[0], away)
				s.run(away + after)
				if s.x[1].n.RequestSwitchover() != nil {
					continue
				}
				asked++
				for range 1000 {
					s.run(10 * time.Millisecond)
					if s.x[0].vip.held && cut {
						s.cut = [2]bool{true, true}
						break
					}
				}
				if s.x[0].vip.held {
					done++
				}
				s.run(2 * time.Second) // less than the dead time: no fence
				if s.x[0].vip.held == s.x[1].vip.held || s.most != 0 {
					t.Fatalf("asked %v after the start (phase %v, cut %v): node 1 has the addresses %v, node 2 %v, both for %v", after, phase, cut, s.x[0].vip.held, s.x[1].vip.held, s.most)
				}
			}
		}
	}
	if t.Logf("%d switchovers accepted, %d done", asked, done); done < asked*4/5 {
		t.Error("too few of them gave node 1 the role")
	}
}

func TestTheNoteOfACrash(t *testing.T) {
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700)) //nolint:gosec // a folder
	path := filepath.Join(dir, "crashes")
	at := time.Unix(1_800_000_000, 0)
	c := OpenCrashNote(path, "boot-a", at)
	if c.Crashed() || len(c.Times()) != 0 {
		t.Error("the first start is no crash")
	}
	c = OpenCrashNote(path, "boot-a", at.Add(time.Minute))
	if !c.Crashed() || len(c.Times()) != 1 {
		t.Errorf("a process that left no word: %v %v", c.Crashed(), c.Times())
	}
	must(t, c.Clean())
	c = OpenCrashNote(path, "boot-a", at.Add(2*time.Minute))
	if c.Crashed() || len(c.Times()) != 1 {
		t.Errorf("after a stop: %v %v", c.Crashed(), c.Times())
	}
	for i := range 100 { // it does not grow, and still says how many
		c = OpenCrashNote(path, "boot-a", at.Add(3*time.Minute+time.Duration(i)*time.Second))
	}
	if n := len(c.Times()); n != maxCrashTimes {
		t.Errorf("%d times", n)
	}
	if c = OpenCrashNote(path, "boot-a", at.Add(time.Hour)); len(c.Times()) != 1 {
		t.Errorf("old ones count: %v", c.Times())
	}
	if c = OpenCrashNote(path, "boot-b", at.Add(time.Hour)); c.Crashed() || len(c.Times()) != 0 {
		t.Error("a start of the machine is no crash of the service")
	}
	for _, bad := range []string{"", "x", "crashes-v1 boot-a run abc\n", "crashes-v1 boot-a run 99999999999\n", strings.Repeat("9 ", 400)} {
		must(t, os.WriteFile(path, []byte(bad), 0o600))
		if c = OpenCrashNote(path, "boot-a", at); len(c.Times()) > 1 {
			t.Errorf("%q: %v", bad, c.Times())
		}
	}
}

// A node that cannot know how the service before it ended counts a crash: to wait for the other node costs some seconds, not to wait in a loop leaves nobody active.
func TestANoteThatCannotBeUsedCountsAsACrash(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	for name, spoil := range map[string]func(dir, path string) string{
		"it cannot be written": func(dir, _ string) string { must(t, os.Chmod(dir, 0o500)); return "boot-a" }, //nolint:gosec // a folder
		"no folder":            func(dir, _ string) string { must(t, os.RemoveAll(dir)); return "boot-a" },
		"others may write":     func(_, path string) string { must(t, os.Chmod(path, 0o666)); return "boot-a" }, //nolint:gosec // the fault
		"damaged":              func(_, path string) string { must(t, os.WriteFile(path, []byte("x"), 0o600)); return "boot-a" },
		"no id of the start":   func(string, string) string { return "" },
	} {
		dir := filepath.Join(t.TempDir(), "run")
		must(t, os.Mkdir(dir, 0o700))
		path := filepath.Join(dir, "crashes")
		must(t, OpenCrashNote(path, "boot-a", at).Clean())
		boot := spoil(dir, path)
		c := OpenCrashNote(path, boot, at.Add(time.Minute))
		if name == "it cannot be written" && os.Geteuid() == 0 {
			continue // root writes all the same
		}
		if !c.Crashed() || c.Why() == "" || len(c.Times()) != 1 {
			t.Errorf("%s: crashed %v, why %q, times %v", name, c.Crashed(), c.Why(), c.Times())
		}
		r := crashedRig(t, 1, c, seenStandby())
		r.now = at.Add(time.Minute)
		_ = r.step(500 * time.Millisecond)
		if d := r.al.detail("ha.service.crashed"); !strings.Contains(d, "it is not known how") || strings.Contains(d, "without being stopped") {
			t.Errorf("%s: the alarm says %q", name, d)
		}
		_ = os.Chmod(dir, 0o700) //nolint:gosec // a folder
	}
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700)) //nolint:gosec // a folder
	if c := OpenCrashNote(filepath.Join(dir, "crashes"), "boot-a", at); c.Crashed() || c.Why() != "" {
		t.Errorf("a note that is only missing is the first start: %v %q", c.Crashed(), c.Why())
	}
}

// It is in the log too.
func TestANoteThatCannotBeUsedIsLogged(t *testing.T) {
	rt, err := RuntimeFrom(fullConfig(t))
	must(t, err)
	var logs []string
	w := wiring(t, &listenLog{})
	w.Logf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
	w.CrashPath, w.Boot = filepath.Join(t.TempDir(), "no", "crashes"), "boot-a"
	_, closer, err := Assemble(rt, w)
	must(t, err)
	_ = closer.Close()
	if !strings.Contains(strings.Join(logs, "\n"), "it is not known how the service before this one ended") {
		t.Errorf("%q", logs)
	}
}

func TestACrashIsAnAlarm(t *testing.T) {
	r := crashedRig(t, 2, fixedCrashes{time.Unix(940, 0), time.Unix(1000, 0)}, seenStandby())
	_ = r.step(500 * time.Millisecond) // it says so before it has settled: it may not live that long
	if d := r.al.detail("ha.service.crashed"); !strings.Contains(d, "2 times") || !strings.Contains(d, "node 2") {
		t.Errorf("the alarm: %q", d)
	}
	_ = r.step(crashAlarmFor)
	if r.al.has("ha.service.crashed") {
		t.Error("it stays for ever")
	}
	many := make(fixedCrashes, maxCrashTimes) // the note keeps no more
	for i := range many {
		many[i] = time.Unix(1000, 0)
	}
	r = crashedRig(t, 2, many, seenStandby())
	_ = r.step(500 * time.Millisecond)
	if d := r.al.detail("ha.service.crashed"); !strings.Contains(d, "at least 20 times") {
		t.Errorf("the alarm of a loop: %q", d)
	}
}

type fixedCrashes []time.Time

func (f fixedCrashes) Crashed() bool        { return true }
func (f fixedCrashes) Times() []time.Time   { return f }
func (f fixedCrashes) Clean() error         { return nil }
func (f fixedCrashes) Why() string          { return "" }
func (f fixedCrashes) PeerLeads(bool) error { return nil }

// realNote gives the service of node 1 of a pair over loopback the note in a new folder.
func realNote(t *testing.T, p *loopPair) string {
	t.Helper()
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700)) //nolint:gosec // a folder
	p.svc[0].Node.Crashes = OpenCrashNote(filepath.Join(dir, "crashes"), "boot-a", time.Now())
	return dir
}

// A service that was asked to stop is no crash, whatever goes wrong while it stops: the addresses stay on, or systemd ends it because it takes too long.
func TestAStopThatGoesWrongIsNoCrash(t *testing.T) {
	p := newLoopPair(t, true)
	dir := realNote(t, p)
	p.start(t, 0)
	time.Sleep(100 * time.Millisecond)
	p.vip[0].releaseErr.Store(true)
	p.cancel[0]()
	if err := <-p.done[0]; err == nil {
		t.Error("the stop did not fail")
	}
	if s := noteFile(t, dir); !strings.HasPrefix(s, "crashes-v1 boot-a ended") {
		t.Errorf("a stop with an error: %q", s)
	}

	p = newLoopPair(t, true)
	dir = realNote(t, p)
	busy, goOn := make(chan struct{}, 100), make(chan struct{})
	p.probe[0] = func(context.Context) bool { busy <- struct{}{}; <-goOn; return true }
	p.start(t, 0)
	<-busy
	p.cancel[0]()
	time.Sleep(200 * time.Millisecond) // the step hangs, and systemd would kill the process now
	if s := noteFile(t, dir); !strings.HasPrefix(s, "crashes-v1 boot-a ended") {
		t.Errorf("a stop that takes too long: %q", s)
	}
	close(goOn)
}

// One that ends by itself is a crash: nobody asked it to.
func TestAServiceThatEndsByItselfIsACrash(t *testing.T) {
	p := newLoopPair(t, true)
	dir := realNote(t, p)
	p.svc[0].Runner.Endpoints = nil
	p.start(t, 0)
	if err := <-p.done[0]; err == nil {
		t.Error("it runs without heartbeats")
	}
	if s := noteFile(t, dir); !strings.HasPrefix(s, "crashes-v1 boot-a run") {
		t.Errorf("%q", s)
	}
}

// notedService is a service from Assemble whose note is in the folder, as osbc-ha runs it.
func notedService(t *testing.T, dir string) *Service {
	t.Helper()
	rt, err := RuntimeFrom(fullConfig(t))
	must(t, err)
	w := wiring(t, &listenLog{})
	w.CrashPath, w.Boot = filepath.Join(dir, "crashes"), "boot-a"
	svc, closer, err := Assemble(rt, w)
	must(t, err)
	t.Cleanup(func() { _ = closer.Close() })
	return svc
}

func noteFile(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "crashes")) //nolint:gosec // a file of the test
	must(t, err)
	return string(b)
}

// The note through the whole program: a service that runs has it, one that was stopped has ended, and the one after a crash knows it.
func TestTheServiceHasTheNoteOfACrash(t *testing.T) {
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700)) //nolint:gosec // a folder
	svc := notedService(t, dir)
	if s := noteFile(t, dir); !strings.HasPrefix(s, "crashes-v1 boot-a run") {
		t.Errorf("a service that runs: %q", s)
	}
	if svc.Node.Crashes == nil || svc.Node.Crashes.Crashed() {
		t.Error("the first start: no note, or a crash")
	}
	svc = notedService(t, dir) // the first one is gone without a word
	if !svc.Node.Crashes.Crashed() {
		t.Error("the crash is not known")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	must(t, <-done)
	if s := noteFile(t, dir); !strings.HasPrefix(s, "crashes-v1 boot-a ended") {
		t.Errorf("a service that was stopped: %q", s)
	}
	if notedService(t, dir).Node.Crashes.Crashed() {
		t.Error("a stop is a crash")
	}
}
