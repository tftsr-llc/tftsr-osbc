// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// lifePeers is fakePeers with the last sign of life of the peer, as the tracker gives it.
type lifePeers struct {
	*fakePeers
	sign time.Time
	byes uint64
}

func (l *lifePeers) Goodbyes() uint64 { return l.byes }

func (l *lifePeers) LastSign() time.Time { return l.sign }

// bmc is the controller of the peer: whether the peer is on, and whether it answers.
type bmc struct {
	on, dead bool
	stuck    bool   // the order to power off has no effect
	during   func() // what happens while it is asked
	asked    int    // for the state alone
	offs     int    // the orders to power off
}

func (b *bmc) fence(ctx context.Context) error {
	if b.during != nil {
		b.during()
	}
	if b.dead {
		return errors.New("no answer")
	}
	if askOnly(ctx) {
		b.asked++
		if b.on {
			return errPeerOn
		}
		return nil
	}
	if err := beforePowerOff(ctx); err != nil {
		return err
	}
	b.offs++
	if b.stuck && b.on {
		return fmt.Errorf("%w: still on", errPeerOn)
	}
	b.on = false
	return nil
}

type handRig struct {
	*rig
	life *lifePeers
	mem  *fakeMemory
	logs []string
}

// handNode is a standby whose peer is silent. formed says whether the pair formed before this process; b is the controller of the peer (nil: no fence).
func handNode(t *testing.T, id int, formed bool, b *bmc) *handRig {
	t.Helper()
	r := &handRig{rig: newRig(t, id)}
	r.life = &lifePeers{fakePeers: r.peers}
	r.mem = &fakeMemory{formed: formed}
	r.n.Peers, r.n.Memory, r.n.formed = r.life, r.mem, formed
	r.n.Listen = func(context.Context, time.Duration) {}
	r.n.Logf = func(f string, a ...any) { r.logs = append(r.logs, fmt.Sprintf(f, a...)) }
	if b != nil {
		r.n.Fence = b.fence
	}
	return r
}

func (r *handRig) run(d time.Duration) {
	for end := r.now.Add(d); r.now.Before(end); {
		_ = r.step(time.Second)
	}
}

func (r *handRig) said(s string) bool { return strings.Contains(strings.Join(r.logs, "\n"), s) }
func (r *handRig) detail(id string) string {
	for _, c := range r.al.conds {
		if c.ID == id {
			return c.Detail
		}
	}
	return ""
}

func TestAPeerThatWasNeverHeardIsNotPoweredOffAndTheAlarmSaysWhy(t *testing.T) {
	for _, id := range []int{1, 2} {
		for _, pol := range []FencePolicy{HoldOnFenceFailure, PromoteOnFenceFailure} {
			b := &bmc{on: true}
			r := handNode(t, id, false, b)
			r.n.Policy = pol
			r.run(time.Hour)
			if b.offs != 0 || b.asked != 0 || r.n.State().Role != Standby {
				t.Fatalf("node %d: %d power offs, %d questions, %v", id, b.offs, b.asked, r.n.State().Role)
			}
			d := r.detail("ha.pair.unformed")
			for _, want := range []string{"there is no record", "does not power node", "ha takeover in its console", "Take over by hand"} {
				if !strings.Contains(d, want) {
					t.Errorf("node %d: the alarm does not say %q: %q", id, want, d)
				}
			}
			if r.al.has("ha.fence.hold") || r.al.has("ha.fence.failed") {
				t.Errorf("node %d: alarms of a fence that was not tried: %+v", id, r.al.conds)
			}
			if tk := r.n.Pair().Takeover; tk == nil || tk.State != "offered" {
				t.Errorf("the takeover is not offered: %+v", tk)
			}
		}
	}
}

// The first node of a pair, installed alone and with no fence, waits for a person whatever the site chose for a fence that fails. Once the pair has formed the
// choice of the site holds, also after this service has started again.
func TestWithNoFenceANodeThatNeverHeardItsPeerWaitsForAPerson(t *testing.T) {
	for _, id := range []int{1, 2} {
		for _, pol := range []FencePolicy{HoldOnFenceFailure, PromoteOnFenceFailure} {
			r := handNode(t, id, false, nil)
			r.n.Policy = pol
			r.run(time.Hour)
			if r.n.State().Role != Standby || r.vip.held {
				t.Fatalf("node %d took the role beside a peer that it never heard", id)
			}
			d := r.detail("ha.pair.unformed")
			for _, want := range []string{"does not take over by itself", "not installed yet", "ha takeover in its console", "Take over by hand"} {
				if !strings.Contains(d, want) {
					t.Errorf("node %d: the alarm does not say %q: %q", id, want, d)
				}
			}
			if r.al.has("ha.fence.hold") {
				t.Errorf("node %d, policy %v: the alarm of a pair that chose to hold: %q", id, pol, r.detail("ha.fence.hold"))
			}
			if tk := r.n.Pair().Takeover; tk == nil || tk.State != "offered" {
				t.Errorf("the takeover is not offered: %+v", tk)
			}
			must(t, r.n.RequestTakeover())
			r.run(5 * time.Second)
			if r.n.State().Role != Active || r.al.has("ha.pair.unformed") {
				t.Errorf("node %d: %v after a person took over", id, r.n.State().Role)
			}
			r.peers.p = seenStandby() // the other node is installed and joins: this one stays active
			r.run(5 * time.Second)
			if r.n.State().Role != Active || r.mem.kept != 1 {
				t.Errorf("node %d: %v, %d records", id, r.n.State().Role, r.mem.kept)
			}

			r = handNode(t, id, true, nil)
			r.n.Policy = pol
			r.run(time.Minute)
			if got := r.n.State().Role; (got == Active) != (pol == PromoteOnFenceFailure) {
				t.Errorf("node %d of a pair that formed, policy %v: %v", id, pol, got)
			}
		}
	}
}

func TestOnceTheNodesHaveHeardEachOtherTheFenceWorksAsBefore(t *testing.T) {
	b := &bmc{on: true}
	r := handNode(t, 1, false, b)
	r.run(10 * time.Second)
	p := seenStandby()
	p.Role, p.Term = Active, 3
	r.peers.p = p
	r.run(10 * time.Second)
	if r.mem.kept != 1 || r.al.has("ha.pair.unformed") || !r.said("the pair is formed") {
		t.Fatalf("kept %d, %+v, %q", r.mem.kept, r.al.conds, r.logs)
	}
	r.peers.p = Peer{}
	r.run(5 * time.Second)
	if b.offs != 1 || r.n.State().Role != Active || r.n.State().Term != 4 {
		t.Errorf("%d power offs, %+v", b.offs, r.n.State())
	}
	if !r.said("node 2 is powered off: its controller confirms it") {
		t.Errorf("a fence that worked is not in the log: %q", r.logs)
	}
}

// The power of the whole site failed: this node comes back, its peer does not. The record lets it act alone.
func TestAfterAPowerFailureTheNodeThatComesBackFencesTheOther(t *testing.T) {
	for id, within := range map[int]time.Duration{1: 4 * time.Second, 2: 2*simDead + fenceTotalTime + time.Second} {
		b := &bmc{}
		r := handNode(t, id, true, b)
		r.run(within)
		if b.offs != 1 || r.n.State().Role != Active {
			t.Errorf("node %d: %d power offs, %v", id, b.offs, r.n.State().Role)
		}
	}
}

func TestARecordThatCannotBeWrittenIsAnAlarmAndIsTriedAgain(t *testing.T) {
	r := handNode(t, 1, false, &bmc{on: true})
	r.mem.err = errors.New("read-only file system")
	p := seenStandby()
	p.Role = Active
	r.peers.p = p
	r.run(5 * time.Second)
	if d := r.detail("ha.pair.unformed"); !strings.Contains(d, "read-only") || !strings.Contains(d, "waits for a person") {
		t.Fatalf("%q", d)
	}
	r.mem.err = nil
	r.run(15 * time.Second)
	if r.mem.kept != 1 || r.al.has("ha.pair.unformed") {
		t.Errorf("%d %+v", r.mem.kept, r.al.conds)
	}
}

func TestAPersonTakesOverWithNoFenceOrADeadController(t *testing.T) {
	for name, b := range map[string]*bmc{"no fence": nil, "a dead controller": {dead: true}} {
		for _, formed := range []bool{true, false} {
			r := handNode(t, 2, formed, b)
			r.run(5 * time.Minute)
			if r.n.State().Role != Standby || r.n.Pair().Takeover == nil {
				t.Fatalf("%s: %v %+v", name, r.n.State().Role, r.n.Pair())
			}
			if d := r.detail("ha.fence.hold") + r.detail("ha.pair.unformed"); !strings.Contains(d, "ha takeover in its console") {
				t.Errorf("%s: no alarm names the way out: %q", name, d)
			}
			must(t, r.n.RequestTakeover())
			if tk := r.n.Pair().Takeover; tk.State != "in_progress" || tk.Since == nil {
				t.Errorf("%+v", tk)
			}
			_ = r.step(2 * time.Second)
			if r.n.State().Role != Standby {
				t.Fatalf("%s: did not listen for a dead time first", name)
			}
			_ = r.step(1500 * time.Millisecond)
			if r.n.State().Role != Active || !r.vip.held {
				t.Fatalf("%s, formed %v: %+v %q", name, formed, r.n.State(), r.logs)
			}
			if d := r.detail("ha.failover"); !strings.Contains(d, "a person said that it is powered off") {
				t.Errorf("the alarm of the failover: %q", d)
			}
			if r.n.Pair().Takeover != nil || r.n.RequestTakeover() == nil {
				t.Error("the takeover goes on after the role was taken")
			}
		}
	}
}

// The statement never takes the place of a fence that was not tried: a formed peer is powered off, and one that was never heard is only asked after.
func TestAWorkingFenceIsTriedBeforeTheStatementCounts(t *testing.T) {
	b := &bmc{on: true}
	r := handNode(t, 1, true, b)
	r.gw = false // nothing is tried without the gateway
	r.run(10 * time.Second)
	r.gw = true
	r.run(2 * time.Second)
	must(t, r.n.RequestTakeover())
	r.run(10 * time.Second)
	if b.offs != 1 || r.n.State().Role != Active {
		t.Errorf("formed: %d power offs, %v", b.offs, r.n.State().Role)
	}

	b = &bmc{on: true}
	r = handNode(t, 1, false, b)
	r.run(10 * time.Second)
	must(t, r.n.RequestTakeover())
	r.run(10 * time.Second)
	if b.offs != 0 || b.asked != 1 || r.n.State().Role != Standby {
		t.Fatalf("a peer that is on: %d power offs, %d questions, %v", b.offs, b.asked, r.n.State().Role)
	}
	tk := r.n.Pair().Takeover
	if tk == nil || tk.State != "failed" || !strings.Contains(tk.Reason, "says that it is powered on") {
		t.Fatalf("%+v", tk)
	}
	r.run(5 * time.Minute)
	if b.asked != 1 || b.offs != 0 {
		t.Errorf("asked again with no statement: %d %d", b.asked, b.offs)
	}
	b.on = false // the person powers it off for real, and says so again
	must(t, r.n.RequestTakeover())
	r.run(5 * time.Second)
	if b.asked != 2 || b.offs != 0 || r.n.State().Role != Active || !strings.Contains(r.detail("ha.failover"), "its controller confirms it") {
		t.Errorf("%d questions, %d power offs, %v, %q", b.asked, b.offs, r.n.State().Role, r.detail("ha.failover"))
	}
}

// Both paths are cut, the active node is healthy and its controller says so, but the power off has no effect: the words of a person do not count against that. Once
// the peer is really off they do, at once, without the wait between two tries of the fence.
func TestAPairThatFormedDoesNotTakeOverWhileTheControllerSaysOn(t *testing.T) {
	for _, id := range []int{1, 2} {
		b := &bmc{on: true, stuck: true}
		r := handNode(t, id, true, b)
		r.run(10 * time.Second)
		if r.n.Pair().Takeover.State != "offered" {
			t.Fatalf("an end of a takeover that nobody asked for: %+v", r.n.Pair().Takeover)
		}
		for range 3 { // said again and again
			before := b.offs
			must(t, r.n.RequestTakeover())
			r.run(5 * time.Second)
			if tk := r.n.Pair().Takeover; r.n.State().Role != Standby || r.vip.held || tk == nil || tk.State != "failed" || !strings.Contains(tk.Reason, "says that it is powered on") {
				t.Fatalf("node %d: %v %+v", id, r.n.State().Role, tk)
			}
			if b.offs == before {
				t.Fatalf("node %d: the controller was not asked for this statement", id)
			}
			if !r.al.has("ha.fence.failed") || !r.al.has("ha.fence.hold") {
				t.Errorf("node %d: %+v", id, r.al.conds)
			}
		}
		b.on = false
		must(t, r.n.RequestTakeover())
		r.run(5 * time.Second)
		if r.n.State().Role != Active || !strings.Contains(r.detail("ha.failover"), "its controller confirms it") {
			t.Errorf("node %d, really off: %v %q", id, r.n.State().Role, r.detail("ha.failover"))
		}
	}
}

// Without a statement the node goes on trying by itself (it is not left in the middle of a fence), and takes over when the power off works.
func TestAControllerThatSaysOnIsTriedAgainWithoutAPerson(t *testing.T) {
	b := &bmc{on: true, stuck: true}
	r := handNode(t, 1, true, b)
	r.run(10 * time.Second)
	must(t, r.n.RequestTakeover())
	r.run(5 * time.Second)
	b.stuck = false
	r.run(40 * time.Second)
	if r.n.State().Role != Active || b.on {
		t.Errorf("%v, %d orders", r.n.State().Role, b.offs)
	}
}

// The controller said "on" and then died with its node: the statement counts, after one more try.
func TestAControllerThatSaidOnAndIsGoneLeavesItToThePerson(t *testing.T) {
	b := &bmc{on: true, stuck: true}
	r := handNode(t, 1, true, b)
	r.run(10 * time.Second)
	b.dead = true
	must(t, r.n.RequestTakeover())
	r.run(5 * time.Second)
	if r.n.State().Role != Active || !strings.Contains(r.detail("ha.failover"), "a person said") {
		t.Errorf("%v %q", r.n.State().Role, r.detail("ha.failover"))
	}
}

// With the real IPMI fencer, from end to end.
func TestTheIPMIFenceStopsAWrongStatement(t *testing.T) {
	f := &fakeIPMI{status: []string{"Chassis Power is on"}}
	r := handNode(t, 1, true, nil)
	r.n.Fence = newFencer(t, f).Fence
	r.run(10 * time.Second)
	must(t, r.n.RequestTakeover())
	r.run(time.Minute)
	if r.n.State().Role != Standby || r.vip.held {
		t.Fatalf("two active nodes: %v", r.n.State())
	}
	f.status = []string{"Chassis Power is off"}
	must(t, r.n.RequestTakeover())
	r.run(5 * time.Second)
	if r.n.State().Role != Active {
		t.Error("the peer is off")
	}
}

// A second request while one stands changes nothing: neither the listening nor the end begins again.
func TestASecondRequestDoesNotMoveTheEndOfTheFirst(t *testing.T) {
	r := handNode(t, 1, true, nil)
	r.run(10 * time.Second)
	at := r.now
	must(t, r.n.RequestTakeover())
	r.gw = false
	r.run(80 * time.Second)
	r.gw = true
	_ = r.step(time.Second)
	must(t, r.n.RequestTakeover())
	if s := r.n.Pair().Takeover.Since; !s.Equal(at) {
		t.Errorf("begun again: %v, first %v", s, at)
	}
	r.gw = false
	r.run(14 * time.Second)
	if tk := r.n.Pair().Takeover; tk.State != "failed" || !strings.Contains(tk.Reason, "in time") {
		t.Errorf("%+v", tk)
	}
}

// A controller that failed long ago is tried again before the statement takes its place, whatever the policy.
func TestAnOldFailureOfTheFenceIsTriedAgainFirst(t *testing.T) {
	b := &bmc{on: true, dead: true}
	r := handNode(t, 1, false, b)
	r.n.Policy = PromoteOnFenceFailure
	r.run(10 * time.Second)
	r.vip.takeErr = errors.New("no such link")
	must(t, r.n.RequestTakeover())
	r.run(3 * time.Minute) // the addresses cannot be taken, and the statement runs out
	if tk := r.n.Pair().Takeover; r.n.State().Role != Standby || tk == nil || tk.State != "failed" || !strings.Contains(tk.Reason, "in time") {
		t.Fatalf("%v %+v", r.n.State().Role, tk)
	}
	r.vip.takeErr, b.dead = nil, false
	r.run(5 * time.Minute)
	if r.n.State().Role != Standby || b.asked != 0 {
		t.Fatalf("acted on a statement that had run out: %v, %d questions", r.n.State().Role, b.asked)
	}
	must(t, r.n.RequestTakeover())
	r.run(10 * time.Second)
	if b.asked != 1 || r.n.State().Role != Standby {
		t.Errorf("%d questions, %v: the controller answers now, and says it is on", b.asked, r.n.State().Role)
	}
}

func TestATakeoverIsRefusedWithItsReason(t *testing.T) {
	quiet := func(r *handRig) { r.run(10 * time.Second) }
	for _, c := range []struct {
		name string
		mk   func(r *handRig)
		want string
	}{
		{"just started", func(r *handRig) { _ = r.step(time.Second) }, "only just started"},
		{"heard on one path", func(r *handRig) { quiet(r); r.peers.p = Peer{OnSecond: true, Role: Active, Term: 2} }, "is heard on the heartbeat paths"},
		{"heard one way only", func(r *handRig) { quiet(r); r.life.sign = r.now.Add(-2 * time.Second) }, "still arrive"},
		{"no gateway", func(r *handRig) { r.gw = false; quiet(r) }, "does not reach its gateway"},
		{"quiesced", func(r *handRig) { r.n.Quiesced = func() bool { return true }; quiet(r) }, "osbc-maint resume"},
		{"active", func(r *handRig) { p := seenStandby(); r.peers.p = p; quiet(r); r.peers.p = Peer{}; quiet(r) }, "the active node already"},
	} {
		r := handNode(t, 1, true, nil)
		c.mk(r)
		if err := r.n.RequestTakeover(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	r := handNode(t, 1, true, nil)
	quiet(r)
	r.life.sign = r.now.Add(-4 * time.Second) // it went silent more than a dead time ago
	if err := r.n.RequestTakeover(); err != nil {
		t.Errorf("a silent peer: %v", err)
	}
}

func TestWhatEndsATakeoverBeforeItActs(t *testing.T) {
	for _, c := range []struct {
		name string
		mk   func(r *handRig)
		want string
	}{
		{"the peer is heard", func(r *handRig) {
			r.peers.p = Peer{OnLink: true, Role: Active, Term: 2}
			_ = r.step(time.Second)
			r.peers.p = Peer{}
		}, "was heard"},
		{"one heartbeat, one way", func(r *handRig) { r.life.sign = r.now.Add(time.Second) }, "was heard"},
		{"the node is quiesced", func(r *handRig) { r.n.Quiesced = func() bool { return true } }, "quiesced"},
	} {
		r := handNode(t, 1, true, nil)
		r.run(10 * time.Second)
		must(t, r.n.RequestTakeover())
		_ = r.step(time.Second)
		c.mk(r)
		r.run(time.Minute)
		tk := r.n.Pair().Takeover
		if r.n.State().Role != Standby || tk == nil || tk.State != "failed" || !strings.Contains(tk.Reason, c.want) || !r.said(c.want) {
			t.Errorf("%s: %v %+v %q", c.name, r.n.State().Role, tk, r.logs)
		}
	}
}

// A heartbeat that comes while the controller is asked, and is gone again when it answers, ends the takeover: the step looks at the peer only before and after.
func TestALifeSignDuringTheQuestionToTheControllerEndsTheTakeover(t *testing.T) {
	for _, formed := range []bool{false, true} {
		b := &bmc{dead: formed} // unformed: the controller says off; formed: it does not answer
		r := handNode(t, 1, formed, b)
		r.run(10 * time.Second)
		must(t, r.n.RequestTakeover())
		b.during = func() { r.now = r.now.Add(20 * time.Second); r.life.sign = r.now.Add(-10 * time.Second) }
		if formed {
			r.now = r.now.Add(40 * time.Second) // the next try of the fence is due
		}
		r.run(4 * time.Second)
		b.during = nil
		r.run(10 * time.Second)
		if r.n.State().Role != Standby {
			t.Errorf("formed %v: active over a peer that showed life", formed)
		}
	}
}

// A gateway that goes away makes this node deaf: it listens again for the whole dead time once it is back.
func TestTheListeningBeginsAgainWhenTheGatewayComesBack(t *testing.T) {
	r := handNode(t, 1, true, nil)
	r.run(10 * time.Second)
	must(t, r.n.RequestTakeover())
	r.gw = false
	r.run(20 * time.Second)
	r.gw = true
	r.run(2 * time.Second)
	if r.n.State().Role != Standby {
		t.Fatal("acted on what a deaf node did not hear")
	}
	r.run(5 * time.Second)
	if r.n.State().Role != Active {
		t.Errorf("%v %+v", r.n.State().Role, r.n.Pair().Takeover)
	}
}

// Asked twice, the first request goes on: the second does not begin the listening again.
func TestATakeoverThatIsAskedAgainGoesOn(t *testing.T) {
	r := handNode(t, 1, true, nil)
	r.run(10 * time.Second)
	for range 3 {
		must(t, r.n.RequestTakeover())
		_ = r.step(time.Second)
	}
	if r.n.State().Role != Active {
		t.Error("asking again held the takeover up")
	}
}

func TestTheAlarmOfHeartbeatsWithAnotherKey(t *testing.T) {
	r := handNode(t, 1, false, nil)
	bad := func(d time.Duration, err error) {
		for end := r.now.Add(d); r.now.Before(end); {
			r.n.HeartbeatRefused(PathLink, err)
			_ = r.step(time.Second)
		}
	}
	bad(5*time.Minute, errSource) // from another address: anybody can do that
	if r.al.has("ha.heartbeat.refused") {
		t.Fatal("raised for packets from another address")
	}
	for range 10 { // bursts with a pause
		for range 1000 {
			r.n.HeartbeatRefused(PathLink, errNotAuthentic)
		}
		r.run(20 * time.Second)
	}
	if r.al.has("ha.heartbeat.refused") {
		t.Fatal("raised for bursts")
	}
	bad(25*time.Second, errNotAuthentic)
	if r.al.has("ha.heartbeat.refused") {
		t.Fatal("raised too soon")
	}
	bad(10*time.Second, errNotAuthentic)
	if d := r.detail("ha.heartbeat.refused"); !strings.Contains(d, "another key") {
		t.Fatalf("%q", d)
	}
	r.run(50 * time.Second) // a pause does not make it flap
	if !r.al.has("ha.heartbeat.refused") {
		t.Fatal("cleared in a pause")
	}
	r.run(20 * time.Second)
	if r.al.has("ha.heartbeat.refused") {
		t.Fatal("not cleared")
	}
	bad(40*time.Second, errOwnID)
	if d := r.detail("ha.heartbeat.refused"); !strings.Contains(d, "node_id") {
		t.Fatalf("%q", d)
	}
	r.life.sign = r.now // the key was put right
	_ = r.step(time.Second)
	if r.al.has("ha.heartbeat.refused") {
		t.Fatal("not cleared when the peer is heard")
	}
	for range 300 { // the peer is heard, and somebody sends rubbish in its name
		r.life.sign = r.now
		r.n.HeartbeatRefused(PathLink, errNotAuthentic)
		_ = r.step(time.Second)
	}
	if r.al.has("ha.heartbeat.refused") {
		t.Error("anybody on the network raises it although the peer is heard")
	}
}

// ---- real services over real sockets

func otherKey(t *testing.T, p *loopPair, i int) {
	t.Helper()
	tr, err := NewTracker(i+1, bytes.Repeat([]byte{7, 9, 4, 1}, KeySize/4), 5000, p.svc[i].Node.Dead)
	must(t, err)
	p.svc[i].Node.Peers, p.svc[i].Runner.Tracker = tr, tr
}

func (p *loopPair) forget() {
	for _, s := range p.svc {
		s.Node.Memory = &fakeMemory{}
	}
}

func (p *loopPair) role(i int) Role { return p.svc[i].Node.State().Role }

func TestServicesOfANewPairNeverPowerEachOtherOff(t *testing.T) {
	alone := newLoopPair(t, true)
	alone.forget()
	alone.start(t, 0) // the service of the other node does not run yet
	keys := newLoopPair(t, true)
	keys.forget()
	otherKey(t, keys, 1)
	keys.start(t, 0)
	keys.start(t, 1)
	time.Sleep(6 * alone.svc[0].Node.Dead)
	for _, p := range []*loopPair{alone, keys} {
		if p.fenced[0].Load()+p.fenced[1].Load() != 0 || p.vip[0].held.Load() || p.vip[1].held.Load() || !p.alarms[0].has("ha.pair.unformed") {
			t.Errorf("%d %d fences, unformed %v", p.fenced[0].Load(), p.fenced[1].Load(), p.alarms[0].has("ha.pair.unformed"))
		}
	}
	alone.start(t, 1)
	within(t, "the pair forms, with one active node", func() bool { return alone.role(0) == Active && alone.role(1) == Standby })
	if alone.fenced[0].Load()+alone.fenced[1].Load() != 0 {
		t.Error("a node was fenced while the pair formed")
	}
	within(t, "the alarm ends", func() bool { return !alone.alarms[0].has("ha.pair.unformed") }) // each says at first that its paths are not proven
	if !alone.svc[0].Node.Memory.Formed() {
		t.Error("not remembered")
	}
}

// The old active node dies, a person takes over on the standby, and the dead node comes back: one active node, and it is the one that carries the calls.
func TestAfterATakeoverByHandTheNodeThatComesBackIsTheStandby(t *testing.T) {
	p := newLoopPair(t, true)
	p.svc[0].Node.Fence, p.svc[1].Node.Fence = nil, nil
	p.start(t, 0)
	p.start(t, 1)
	within(t, "node 1 active", func() bool {
		return p.role(0) == Active && p.role(1) == Standby && p.svc[1].Node.Peers.Peer(time.Now()).Term == 1
	})
	if err := p.svc[1].Node.RequestTakeover(); err == nil {
		t.Fatal("taken over from a node that is heard")
	}
	p.crash(0)
	within(t, "node 2 holds", func() bool { return p.alarms[1].has("ha.fence.hold") })
	within(t, "the request is taken", func() bool { return p.svc[1].Node.RequestTakeover() == nil })
	within(t, "node 2 active", func() bool { return p.role(1) == Active && p.vip[1].held.Load() })
	term := p.svc[1].Node.State().Term

	back := p.restart(t, 0)
	within(t, "node 1 hears node 2", func() bool { q := back.Peers.Peer(time.Now()); return q.OnLink && q.OnSecond })
	for range 40 {
		time.Sleep(20 * time.Millisecond)
		if back.State().Role != Standby || p.role(1) != Active {
			t.Fatalf("%v %v", back.State(), p.svc[1].Node.State())
		}
	}
	if p.svc[1].Node.State().Term != term {
		t.Error("the term changed")
	}
}

// The statement was wrong: the old active node lives behind cut cables. Two are active until the paths are back, and then one, by the terms.
func TestAWrongStatementIsHealedWhenTheNodesHearEachOther(t *testing.T) {
	for _, id := range []int{1, 2} { // the node that is taken over on
		w := newWorld(t, 7, HoldOnFenceFailure, false)
		w.run(20 * time.Second)
		a, s := w.nodes[2-id], w.nodes[id-1]
		if a.n.State().Role != Active { // the lower id is active at first
			w.run(switchCooldown)
			must(t, s.n.RequestSwitchover())
			w.run(20 * time.Second)
		}
		if a.n.State().Role != Active || s.n.State().Role != Standby {
			t.Fatalf("%v %v", a.n.State(), s.n.State())
		}
		w.cut = [2][2]bool{{true, true}, {true, true}}
		w.run(20 * time.Second)
		must(t, s.n.RequestTakeover())
		w.wrong = true
		w.run(10 * time.Second)
		if !a.vip.held || !s.vip.held {
			t.Fatal("the wrong statement did not make two active nodes: the test shows nothing")
		}
		w.cut = [2][2]bool{}
		w.run(3 * time.Second)
		if a.vip.held == s.vip.held || a.n.State().Role == s.n.State().Role {
			t.Errorf("taken over on node %d: %v %v", id, a.n.State(), s.n.State())
		}
	}
}

// ---- the control socket

type fakeHand struct {
	fakeSwitch
	asked atomic.Int32
	err   error
}

func (f *fakeHand) RequestTakeover() error { f.asked.Add(1); return f.err }

func TestTheControlSocketTakesTheStatementOfThePersonAndNothingLess(t *testing.T) {
	for _, uid := range []int{4242, 0} { // the management service, and root on the host
		asUID(t, uid)
		f := &fakeHand{}
		p := startControl(t, 4242, f)
		ask := func(req string) error {
			_, err := LocalCall(context.Background(), p, uid, []byte(req), 5*time.Second)
			return err
		}
		for _, req := range []string{"takeover", "takeover ", "takeover yes", "takeover the other node is powered off", "takeover " + TakeoverPhrase + " "} {
			if err := ask(req); err == nil || !strings.Contains(err.Error(), TakeoverPhrase) || f.asked.Load() != 0 {
				t.Errorf("%q: %v", req, err)
			}
		}
		if err := AskTakeover(context.Background(), p, uid); err != nil || f.asked.Load() != 1 {
			t.Errorf("uid %d: %v %d", uid, err, f.asked.Load())
		}
		f.err = errors.New("node 1 is heard")
		var re *SyncRefused
		if err := AskTakeover(context.Background(), p, uid); !errors.As(err, &re) || re.Reason != "node 1 is heard" {
			t.Errorf("uid %d: %v", uid, err)
		}
		if err := ask(ctlSwitchover); (err == nil) != (uid != 0) {
			t.Errorf("uid %d asks for a switchover: %v", uid, err)
		}
	}
}

func TestTheStatusFileCarriesTheTakeover(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, tk := range []*PairTakeover{nil, {State: "offered"}, {State: "in_progress", Since: &now}, {State: "failed", Since: &now, Reason: "node 1 was heard"}} {
		if err := checkPair(&PairStatus{Peer: PairPeer{Role: "unknown", Quiesced: "unknown"}, Switchover: PairSwitch{State: "idle"}, Takeover: tk}); err != nil {
			t.Errorf("%+v: %v", tk, err)
		}
	}
	for _, tk := range []*PairTakeover{{}, {State: "done"}, {State: "offered", Since: &now}, {State: "in_progress"}, {State: "failed"}, {State: "offered", Reason: "x"},
		{State: "failed", Since: &now, Reason: "a\x1b[2J"}, {State: "failed", Since: &now, Reason: strings.Repeat("x", 400)}} {
		if err := checkPair(&PairStatus{Peer: PairPeer{Role: "unknown", Quiesced: "unknown"}, Switchover: PairSwitch{State: "idle"}, Takeover: tk}); err == nil {
			t.Errorf("%+v accepted", tk)
		}
	}
}
