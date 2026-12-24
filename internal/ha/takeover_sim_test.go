// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// world is two real nodes with real trackers and real records of the pair, on a clock of its own: machines that lose power, cables that are cut in one direction,
// gateways and controllers that go away, services that start again, keys that are changed, and a person who takes over by hand.
type world struct {
	t      *testing.T
	rng    *rand.Rand
	now    time.Time
	beatAt time.Time
	epoch  uint64
	nodes  [2]*worldNode
	cut    [2][2]bool // [path][the node that sends]
	hold   [2][2]bool // the same: what is sent is held back on the way, and all of it arrives when that ends
	held   [2][2][]heldBeat
	log    []string
	wrong  bool // a person said that a node that runs is powered off, and the pair has not healed since
	chose  bool // a node took over because its site chose to when the fence fails ("promote"), and the pair has not healed since
	calm   time.Duration
	healed int // how often a pair that this happened to was one again
	both   time.Duration
	orders int // power off orders carried out
	taken  int // takeovers by hand that made a node active
	kept   int // takeovers on what was known before a crash
}

type heldBeat struct {
	m  []byte
	at time.Time
}

type worldNode struct {
	w      *world
	id     int
	on     bool // powered
	gw     bool
	bmc    bool // its controller answers
	stuck  bool // an order to power it off has no effect
	saidOn bool // the controller of the other node, when last asked, said that it is on
	fence  bool // the other node has a way to power this one off
	policy FencePolicy
	key    byte
	n      *Node
	tr     *Tracker
	vip    *fakeVIP
	vlog   []string
	al     *fakeAlarms
	path   string
	slow   time.Duration // how long an order to power this node off takes to work
	login  time.Duration // how long its controller takes before it takes an order
	offAt  []time.Time   // the orders on their way
	co     *worldStep    // the step it is in, when that takes longer than a moment
	last   time.Time     // when it was last active, as its note in /run says: a power off wipes that
	ctx    context.Context
	kill   context.CancelFunc
	heard  map[byte]bool // the keys with which this node has heard the other: the truth, kept by the test
	addr   [2]int        // the addresses of the two paths in its settings: the nodes hear each other on a path when they have the same
	runs   [2]int        // the ones its service runs on
	knows  [2]bool       // on which paths it has heard the other since the addresses were changed, here or there: the truth, kept by the test
	with   time.Duration // for how long it has heard the other one since that one last started: it knows by then what that one runs on
	leaves time.Time     // since when its service is ending: it says goodbye, and then starts again
	halts  bool          // it does not start again: the machine is shut down
	crash  bool          // its service ended without a word, and the next one knows
	starts int           // of the machine
	noNote bool          // the next one does not know
}

// ended says whether a service that is ending has said its goodbye for long enough, by the rule of Service.Run.
func (x *worldNode) ended() bool {
	el := x.w.now.Sub(x.leaves)
	return el >= worldTick+x.n.Dead || el >= worldTick+2*worldBeat && (!x.n.State().HandedOver || x.n.PeerTookOver())
}

// shutDown ends the service in order and then switches the machine off.
func (x *worldNode) shutDown() {
	if x.w.note("node %d is shut down", x.id); x.co != nil || !x.leaves.IsZero() {
		x.powerOff()
		return
	}
	x.n.Leaving(false)
	_ = x.n.Stop(x.ctx)
	x.leaves, x.halts = x.w.now, true
}

// moves gives the node other addresses and starts its service again: in order, so that it can say so, or as after a crash.
func (x *worldNode) moves(addr [2]int, inOrder bool) {
	x.addr = addr
	if x.w.note("node %d gets the addresses %v, in order: %v", x.id, addr, inOrder); !x.on {
		return
	}
	if !inOrder || x.co != nil || !x.leaves.IsZero() {
		x.crash = true
		x.boot()
		return
	}
	x.n.Leaving(x.addr != x.runs)
	_ = x.n.Stop(x.ctx)
	x.leaves = x.w.now
}

type worldNote struct {
	x   *worldNode
	was bool
}

func (n *worldNote) WasActive() bool          { return n.was }
func (n *worldNote) Keep(now time.Time) error { n.x.last = now; return nil }
func (n *worldNote) Clear() error             { n.x.last = time.Time{}; return nil }

// worldStep is a step of a node that goes on while the world does: it runs until it has to wait, and goes on from there at the next tick, so that two nodes that
// listen and fence at the same time really do it side by side.
type worldStep struct {
	next  func() (struct{}, bool)
	end   func()
	yield func(struct{}) bool
	was   Role
	dead  bool // the service was killed, or the machine has no power
	owed  time.Duration
}

// wait lets the world go on until the time has passed or the process is dead.
func (s *worldStep) wait(d time.Duration) {
	for s.owed += d; s.owed >= worldTick && !s.dead; s.owed -= worldTick {
		s.dead = !s.yield(struct{}{}) || s.dead
	}
}

// killed ends the process of the node, in the middle of a step too. An order that the controller took goes on without it.
func (x *worldNode) killed() {
	if x.kill != nil {
		x.kill()
	}
	if s := x.co; s != nil {
		x.co, s.dead = nil, true
		s.end()
	}
}

// step begins a step of the node, or goes on with the one it is in, and says whether it ended.
func (x *worldNode) step() (was Role, ended bool) {
	if x.co == nil {
		s, n, ctx := &worldStep{was: x.n.State().Role}, x.n, x.ctx
		s.next, s.end = iter.Pull(func(yield func(struct{}) bool) {
			s.yield = yield
			_ = n.Step(ctx)
		})
		x.co = s
	}
	s := x.co
	if _, more := s.next(); more {
		return s.was, false
	}
	x.co = nil
	return s.was, true
}

const worldTick, worldBeat = 250 * time.Millisecond, 500 * time.Millisecond

func newWorld(t *testing.T, seed int64, policy FencePolicy, fence bool) *world {
	t.Helper()
	w := &world{t: t, rng: rand.New(rand.NewSource(seed)), now: time.Unix(1_800_000_000, 0), epoch: 100} //nolint:gosec // a simulation
	dir := t.TempDir()
	for i := range w.nodes {
		w.nodes[i] = &worldNode{w: w, id: i + 1, on: true, gw: true, bmc: true, fence: fence, policy: policy, path: filepath.Join(dir, fmt.Sprint(i+1), "peer-heard"), heard: map[byte]bool{}}
		must(t, os.Mkdir(filepath.Dir(w.nodes[i].path), 0o700))
	}
	for _, x := range w.nodes {
		x.boot()
	}
	return w
}

func (x *worldNode) other() *worldNode { return x.w.nodes[2-x.id] }

func (w *world) note(f string, a ...any) {
	w.log = append(w.log, fmt.Sprintf("%8s ", w.now.Sub(time.Unix(1_800_000_000, 0)))+fmt.Sprintf(f, a...))
}

func worldKey(k byte) []byte {
	b := append([]byte(nil), key...)
	b[0] = k
	return b
}

// boot starts the service of the node: a new process, which knows only what is on the disk.
func (x *worldNode) boot() {
	w := x.w
	x.killed()
	x.leaves, x.halts = time.Time{}, false
	for p := range x.addr {
		x.knows[p] = x.knows[p] && x.addr[p] == x.runs[p]
	}
	x.runs, x.other().with = x.addr, 0
	w.epoch++
	tr, err := NewTracker(x.id, worldKey(x.key), w.epoch, 3*time.Second)
	must(w.t, err)
	if x.vip == nil {
		x.vip = &fakeVIP{log: &x.vlog}
	}
	x.tr, x.al = tr, &fakeAlarms{}
	path := func(p int) RuntimePath {
		at := func(id int) netip.Addr { return netip.AddrFrom4([4]byte{10, byte(p), byte(x.addr[p]), byte(id)}) } //nolint:gosec // small numbers
		return RuntimePath{Local: at(x.id), Peer: at(3 - x.id)}
	}
	rt := Runtime{NodeID: x.id, Link: path(0), Second: path(1)}
	x.n = &Node{ID: x.id, PeerID: 3 - x.id, Peers: tr, VIP: x.vip, Alarms: x.al, Dead: tr.Dead(), HoldDownFor: tr.Dead(), Policy: x.policy,
		Gateway: func(context.Context) bool { return x.gw }, Now: func() time.Time { return w.now },
		Listen: func(_ context.Context, d time.Duration) {
			if s := x.co; s != nil {
				s.wait(d)
			}
		},
		Logf: func(f string, a ...any) { w.note("node %d says: "+f, append([]any{x.id}, a...)...) }}
	if x.other().fence {
		rt.Fence = &RuntimeFence{SystemUUID: testUUID}
		x.n.Fence = x.powerOffOther
	}
	x.n.Memory = OpenPairRecord(x.path, worldKey(x.key), rt)
	x.n.Off = simOff(x.path, x.starts, worldKey(x.key), rt, x.crash && !x.noNote, func() time.Time { return w.now })
	x.n.Crashes, x.crash = simNote{x.crash && !x.noNote}, false
	x.n.Recent = &worldNote{x: x, was: !x.last.IsZero() && w.now.Sub(x.last) <= activeNoteFor}
	x.ctx, x.kill = context.WithCancel(context.Background())
	must(w.t, x.n.Start(x.ctx))
	w.note("node %d starts", x.id)
}

// powerOffOther is the fence of this node: the controller of the other one.
func (x *worldNode) powerOffOther(ctx context.Context) error {
	o := x.other()
	x.saidOn = o.bmc && o.on && (askOnly(ctx) || o.stuck)
	if !o.bmc {
		return errors.New("no answer")
	}
	if askOnly(ctx) {
		if o.on {
			return errPeerOn
		}
		return nil
	}
	s := x.co
	s.wait(o.login)
	if err := beforePowerOff(ctx); err != nil {
		return err
	}
	if s.dead { // it may have another key and other addresses by now
		return errors.New("this process has ended")
	}
	if !x.heard[x.key] {
		x.w.fail("node %d powers off a peer that it never heard with this key", x.id)
	}
	if x.knows != bothPaths {
		x.w.fail("node %d powers off a peer that it has not heard on both paths since the addresses changed: %v", x.id, x.knows)
	}
	if o.on && o.runs != x.runs && x.with >= 4*time.Second {
		x.w.fail("node %d powers off a healthy peer that runs on other addresses, and had the time to learn that", x.id)
	}
	x.w.orders++
	if o.on && o.stuck {
		x.w.note("the power off of node %d has no effect", o.id)
		return peerStillOn(true, errors.New("no effect"))
	}
	if o.on && o.slow > 0 {
		x.w.note("node %d orders the power off of node %d, which takes %v", x.id, o.id, o.slow)
		o.offAt = append(o.offAt, x.w.now.Add(o.slow))
		for o.on && !s.dead {
			s.wait(worldTick)
		}
		if s.dead {
			return errors.New("this process has ended")
		}
	}
	if o.on {
		o.powerOff()
	}
	x.saidOn = false
	return nil
}

func (x *worldNode) powerOff() {
	x.w.note("node %d is off", x.id)
	x.starts++
	x.on, x.vip.held, x.offAt, x.last, x.leaves, x.halts = false, false, nil, time.Time{}, time.Time{}, false
	x.killed()
}

func (w *world) fail(f string, a ...any) {
	w.t.Helper()
	w.t.Fatalf("%s\n%s", fmt.Sprintf(f, a...), strings.Join(w.log[max(0, len(w.log)-60):], "\n"))
}

// arrives says whether what node x sends on a path gets to the other one.
func (w *world) arrives(p Path, x *worldNode) bool {
	return !w.cut[p][x.id-1] && !w.hold[p][x.id-1] && x.runs[p] == x.other().runs[p]
}

// beat sends the heartbeats that are due.
func (w *world) beat() {
	if w.now.Before(w.beatAt) {
		return
	}
	w.beatAt = w.now.Add(worldBeat)
	for _, x := range w.nodes {
		if !x.on {
			continue
		}
		for _, p := range []Path{PathLink, PathSecond} {
			m := x.tr.BuildFor(p, x.n.State(), w.now)
			o := x.other()
			if q := &w.held[p][x.id-1]; w.hold[p][x.id-1] {
				if *q = append(*q, heldBeat{m, w.now}); len(*q) > 100 {
					*q = (*q)[1:]
				}
				continue
			} else if o.on {
				for _, old := range *q { // the addresses that they were sent to are those of then: that they do no harm is what is tested
					n := o.tr.Goodbyes()
					if _ = o.tr.Receive(p, old.m, w.now); o.tr.Goodbyes() != n && w.now.Sub(old.at) > o.n.Dead {
						w.fail("node %d believes the word of a heartbeat that was held back for %v", o.id, w.now.Sub(old.at))
					}
				}
				*q = nil
			}
			if o.on && w.arrives(p, x) {
				_ = o.tr.Receive(p, m, w.now)
			}
		}
	}
	for _, x := range w.nodes {
		if p := x.tr.Peer(w.now); x.on && (p.OnLink || p.OnSecond) {
			x.heard[x.key] = true
			if p.Moves {
				x.knows = [2]bool{}
			} else {
				x.knows = [2]bool{x.knows[0] || p.OnLink, x.knows[1] || p.OnSecond}
			}
			if o := x.other(); o.on && (w.arrives(PathLink, x) && w.arrives(PathLink, o) || w.arrives(PathSecond, x) && w.arrives(PathSecond, o)) {
				x.with += worldBeat
			}
		}
	}
}

func (w *world) tick() {
	w.now = w.now.Add(worldTick)
	w.beat()
	for _, x := range w.nodes {
		if x.on && slices.ContainsFunc(x.offAt, func(at time.Time) bool { return !w.now.Before(at) }) {
			x.powerOff()
		}
	}
	for _, i := range w.rng.Perm(2) {
		x := w.nodes[i]
		if x.on && !x.leaves.IsZero() { // its service says goodbye, and decides nothing more
			if x.ended() {
				if x.n.lastLook(); x.halts {
					x.powerOff()
				} else {
					x.boot()
				}
			}
			continue
		}
		if x.on {
			was, ended := x.step()
			if !ended {
				continue
			}
			if is := x.n.State().Role; is != was {
				w.note("node %d is %s, was %s", x.id, roleName(is), roleName(was))
				if is == Active && strings.Contains(x.n.failoverText, "a person said") {
					if w.taken++; x.saidOn {
						w.fail("node %d takes over on the word of a person although the controller says that node %d is on", x.id, x.other().id)
					}
				}
				if is == Active && strings.Contains(x.n.failoverText, "before the last crash") {
					w.kept++
					if o := x.other(); x.saidOn {
						w.fail("node %d takes over on what it knew before a crash although the controller says that node %d is on", x.id, o.id)
					} else if o.on && !w.wrong && !w.chose {
						// accepted by the owner: it was switched on while nothing of it arrives here
						if w.wrong = true; w.arrives(PathLink, o) && w.arrives(PathSecond, o) && w.now.Sub(o.n.start) > time.Second {
							w.fail("node %d takes over from node %d, whose heartbeats arrive", x.id, o.id)
						}
					}
				}
				if is == Active && strings.Contains(x.n.failoverText, "the site chose") {
					if w.chose = true; x.policy != PromoteOnFenceFailure {
						w.fail("node %d takes over without a confirmation, and nobody chose that", x.id)
					}
				}
			}
		}
	}
	w.heals()
	// Two that hear each other and took the role in the same moment are settled by the terms within a round of heartbeats, as before this work. Two that do not hear
	// each other stay two, and that is what must never be.
	if w.nodes[0].vip.held && w.nodes[1].vip.held {
		w.both += worldTick
	} else {
		w.both = 0
	}
	if w.both > 1500*time.Millisecond && !w.wrong && !w.chose {
		w.fail("two active nodes, and nobody said anything wrong")
	}
}

// heals forgets what a person or a choice of the site did once the two nodes hear each other and one is active: from then on the rules hold again.
func (w *world) heals() {
	a, b := w.nodes[0], w.nodes[1]
	pa, pb := a.tr.Peer(w.now), b.tr.Peer(w.now)
	if !a.on || !b.on || !pa.OnLink || !pb.OnLink || !pa.OnSecond || !pb.OnSecond || a.vip.held == b.vip.held {
		w.calm = 0
		return
	}
	if w.calm += worldTick; w.calm >= 2*time.Second && (w.wrong || w.chose) {
		w.wrong, w.chose = false, false
		w.healed++
	}
}

func (w *world) run(d time.Duration) {
	for end := w.now.Add(d); w.now.Before(end); {
		w.tick()
	}
}

// something happens to one of the nodes or to what is between them.
func (w *world) something(liar bool) {
	x := w.nodes[w.rng.Intn(2)]
	switch w.rng.Intn(19) {
	case 0:
		if x.on {
			x.powerOff()
		}
	case 1, 2:
		if !x.on {
			x.on = true
			x.boot()
		}
	case 3:
		p, i := w.rng.Intn(2), w.rng.Intn(2)
		w.cut[p][i] = !w.cut[p][i]
		w.note("cut %v", w.cut)
	case 4:
		all := w.rng.Intn(2) == 0
		w.cut = [2][2]bool{{all, all}, {all, all}}
		w.note("cut %v", w.cut)
	case 5, 6:
		x.gw = w.rng.Intn(4) != 0
		w.note("node %d gateway %v", x.id, x.gw)
	case 7:
		x.bmc, x.stuck = w.rng.Intn(3) != 0, w.rng.Intn(3) == 0
		w.note("controller of node %d %v, stuck %v", x.id, x.bmc, x.stuck)
	case 8:
		if x.on { // the service is killed and comes back
			x.crash = true
			x.boot()
		}
	case 9:
		if w.rng.Intn(4) == 0 { // the key of one node is changed, and its service starts again
			x.key = byte(w.rng.Intn(3)) //nolint:gosec // 0 to 2
			w.note("node %d has key %d", x.id, x.key)
			if x.on {
				x.boot()
			}
		}
	case 10, 11: // the addresses of one path are changed on one node, or both paths by hand
		addr := x.addr
		p := w.rng.Intn(2)
		addr[p] = w.rng.Intn(2)
		if w.rng.Intn(3) == 0 {
			addr[1-p] = w.rng.Intn(2)
		}
		x.moves(addr, w.rng.Intn(3) != 0)
	case 12: // what is sent on a path is held back for a while
		p, i := w.rng.Intn(2), w.rng.Intn(2)
		w.hold[p][i] = !w.hold[p][i]
		w.note("held back %v", w.hold)
	case 13: // the gateway of both goes or comes, one a moment after the other
		gw := !x.gw
		x.gw = gw
		w.note("the gateways %v", gw)
		w.run(time.Duration(w.rng.Intn(12)) * worldTick)
		x.other().gw = gw
	case 14:
		if x.on && w.rng.Intn(2) == 0 {
			x.shutDown()
		}
	default: // a person takes over on x
		if !x.on || !x.leaves.IsZero() || (!liar && x.other().on) {
			return
		}
		err := x.n.RequestTakeover()
		w.note("a person takes over on node %d (the other is on: %v): %v", x.id, x.other().on, err)
		if err == nil && x.other().on {
			w.wrong = true
		}
	}
}

// heal puts everything right, and there is one active node soon after.
func (w *world) heal() {
	w.note("all is put right")
	w.cut, w.hold = [2][2]bool{}, [2][2]bool{}
	for range 2 { // twice: a node that starts in the very moment in which the other one acts on its silence is powered off once more
		for _, x := range w.nodes {
			x.gw, x.bmc, x.stuck = true, true, false
			if !x.on || x.key != 0 || x.addr != [2]int{} || !x.leaves.IsZero() {
				x.on, x.key, x.addr = true, 0, [2]int{}
				x.boot()
			}
		}
		w.run(time.Minute) // longer than an order that is on its way takes to work
	}
	if a, b := w.nodes[0], w.nodes[1]; a.vip.held == b.vip.held || !a.on || !b.on || (a.n.State().Role == Active) == (b.n.State().Role == Active) {
		w.fail("not one active node after all was put right: %+v %+v", a.n.State(), b.n.State())
	}
}

// Whatever happens to a pair: no node powers off a peer that it never heard, there are never two active nodes unless a person made a wrong statement that nothing
// contradicted or a site that chose "promote" took over after a fence that failed, no statement counts against a controller that says "on", and once all is put
// right there is one.
func TestWhateverHappensToAPairTheRulesHold(t *testing.T) {
	t.Parallel() // a simulation of its own: minutes on a slow machine
	seeds := int64(150)
	if testing.Short() {
		seeds = 30
	}
	least := 30
	if testing.Short() {
		least = 10
	}
	orders, taken, healed, kept := 0, 0, 0, 0
	for seed := int64(1); seed <= seeds; seed++ {
		policy := HoldOnFenceFailure
		if seed%5 == 0 {
			policy = PromoteOnFenceFailure
		}
		w := newWorld(t, seed, policy, seed%4 != 0)
		if seed%4 == 1 { // a power off takes its time
			w.nodes[0].slow, w.nodes[1].slow = time.Duration(w.rng.Intn(40))*time.Second, time.Duration(w.rng.Intn(40))*time.Second
		}
		if seed%8 > 3 { // and so does the way to it
			w.nodes[0].login, w.nodes[1].login = time.Duration(w.rng.Intn(15))*time.Second, time.Duration(w.rng.Intn(15))*time.Second
		}
		if seed%3 == 0 {
			w.nodes[1].powerOff() // a pair of which only one node was ever started
		}
		for range 120 {
			w.something(seed%3 == 1)
			w.run(time.Duration(w.rng.Intn(16)) * worldTick * 2)
		}
		w.heal()
		orders += w.orders
		taken += w.taken
		healed += w.healed
		kept += w.kept
	}
	if t.Logf("%d power offs, %d takeovers by hand, %d pairs healed, %d takeovers on what was known before a crash", orders, taken, healed, kept); orders < least || taken < least || healed < 3 {
		t.Error("the runs show little")
	}
}
