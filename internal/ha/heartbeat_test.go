// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"testing"
	"time"
)

var key = func() []byte {
	k := make([]byte, KeySize)
	for i := range k {
		k[i] = byte(i*7 + 3)
	}
	return k
}()

const dead = 2 * time.Second

func newPair(t *testing.T) (a, b *Tracker) {
	t.Helper()
	a, err := NewTracker(1, key, 100, dead)
	if err != nil {
		t.Fatal(err)
	}
	b, err = NewTracker(2, key, 200, dead)
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}

var now0 = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

func state(role Role, term uint64) State {
	return State{Role: role, Term: term, Gateway: true, Ready: true}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// handshake is two round trips on the link at a time: each node has then heard the other echo it.
func handshake(t *testing.T, a *Tracker, sa State, b *Tracker, sb State, now time.Time) {
	t.Helper()
	must(t, b.Receive(PathLink, a.Build(sa, now), now))
	must(t, a.Receive(PathLink, b.Build(sb, now), now))
	must(t, b.Receive(PathLink, a.Build(sa, now), now))
	must(t, a.Receive(PathLink, b.Build(sb, now), now))
}

func TestAHeartbeatRoundTripsAndTheTrackerSeesThePeer(t *testing.T) {
	a, b := newPair(t)
	m := a.Build(state(Active, 5), now0)
	if len(m) != MessageSize {
		t.Fatalf("%d bytes", len(m))
	}
	must(t, b.Receive(PathLink, m, now0))
	if p := b.Peer(now0); p.OnLink || p.OnSecond || p.Role != Unknown {
		t.Errorf("a heartbeat that has not been answered proves nothing yet, and what the peer says is not reported: %+v", p)
	}
	handshake(t, a, state(Active, 5), b, state(Standby, 0), now0)
	p := b.Peer(now0.Add(time.Second))
	if !p.OnLink || p.OnSecond || p.Role != Active || p.Term != 5 || !p.Gateway || !p.GatewayKnown || !p.Ready || p.HandedOver {
		t.Errorf("%+v", p)
	}
	t1 := now0.Add(time.Second)
	must(t, a.Receive(PathLink, b.Build(state(Standby, 0), t1), t1)) // a hears b at t1, so what a sends next echoes a heartbeat b sent at t1
	must(t, b.Receive(PathSecond, a.BuildFor(PathSecond, state(Active, 5), t1), t1))
	if p := b.Peer(t1); !p.OnLink || !p.OnSecond {
		t.Errorf("%+v", p)
	}
	if p := b.Peer(now0.Add(3 * time.Second)); p.OnLink || !p.OnSecond {
		t.Errorf("a path silent for longer than the dead time is lost; the other stays: %+v", p)
	}
	if p := b.Peer(now0.Add(4 * time.Second)); p.OnLink || p.OnSecond || p.Role != Unknown {
		t.Errorf("%+v", p)
	}
}

func TestAHeartbeatThatIsNotAuthenticRefused(t *testing.T) {
	a, b := newPair(t)
	good := a.Build(state(Active, 5), now0)
	for name, f := range map[string]func([]byte) []byte{
		"one bit of the term": func(m []byte) []byte { m = append([]byte(nil), m...); m[20] ^= 1; return m },
		"one bit of the mac":  func(m []byte) []byte { m = append([]byte(nil), m...); m[len(m)-1] ^= 1; return m },
		"cut short":           func(m []byte) []byte { return m[:len(m)-1] },
		"too long":            func(m []byte) []byte { return append(append([]byte(nil), m...), 0) },
		"empty":               func([]byte) []byte { return nil },
		"the version":         func(m []byte) []byte { m = append([]byte(nil), m...); m[0] = 9; return m },
	} {
		if err := b.Receive(PathLink, f(good), now0); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	other := make([]byte, KeySize)
	for i := range other {
		other[i] = byte(i + 1)
	}
	o, _ := NewTracker(1, other, 100, dead)
	if err := b.Receive(PathLink, o.Build(state(Active, 5), now0), now0); err == nil {
		t.Error("a heartbeat made with another key was accepted")
	}
	if p := b.Peer(now0); p.OnLink || p.OnSecond {
		t.Errorf("a refused heartbeat marked a path alive: %+v", p)
	}
	if err := b.Receive(Path(7), good, now0); err == nil {
		t.Error("a path that does not exist")
	}
}

func TestAHeartbeatWithThisNodesOwnIdIsRefusedAndCountedOnlyForAnotherProcess(t *testing.T) {
	a, _ := newPair(t)
	same, _ := NewTracker(1, key, 300, dead) // a second node 1: a copied configuration
	if err := a.Receive(PathLink, same.Build(state(Active, 1), now0), now0); err == nil {
		t.Error("a heartbeat with this node's own id was accepted")
	}
	if a.Conflicts() != 1 {
		t.Errorf("the conflict is counted for the alarm: %d", a.Conflicts())
	}
	// this node's own heartbeat sent back is a reflection, not a second node
	if err := a.Receive(PathSecond, a.Build(state(Active, 1), now0), now0); err == nil {
		t.Error("a reflected heartbeat was accepted")
	}
	if a.Conflicts() != 1 {
		t.Errorf("a reflection was counted as a conflict: %d", a.Conflicts())
	}
}

func TestAHeartbeatOfANodeThatIsNeitherOneNorTwoIsRefused(t *testing.T) {
	a, _ := newPair(t)
	third, _ := NewTracker(1, key, 5, dead)
	m := third.Build(state(Active, 1), now0)
	m[1] = 3 // node 3, made with the right key
	copy(m[MessageSize-32:], third.mac(m[:MessageSize-32]))
	if err := a.Receive(PathLink, m, now0); err == nil {
		t.Error("a heartbeat of node 3 was accepted")
	}
	if a.Conflicts() != 0 {
		t.Error("an unknown node is not a conflict of ids")
	}
}

func TestAReplayedOrReorderedHeartbeatIsRefusedOnThePathItIsBeyond(t *testing.T) {
	a, b := newPair(t)
	m1 := a.Build(state(Active, 5), now0)
	m2 := a.Build(state(Active, 5), now0)
	must(t, b.Receive(PathLink, m2, now0))
	for name, m := range map[string][]byte{"the same again": m2, "an older one": m1} {
		if err := b.Receive(PathLink, m, now0.Add(time.Second)); err == nil {
			t.Errorf("%s: accepted on the path it was already beyond", name)
		}
	}
}

func TestThePathsAreMergedBySequenceSoAnOldHeartbeatNeverOverridesANewerOne(t *testing.T) {
	a, b := newPair(t)
	handshake(t, a, state(Standby, 0), b, state(Standby, 0), now0)
	t1 := now0.Add(500 * time.Millisecond)
	oldStandby := a.BuildFor(PathSecond, state(Standby, 0), t1) // sent first, on the second path, arrives late
	newActive := a.Build(state(Active, 5), t1)
	must(t, b.Receive(PathLink, newActive, t1))
	must(t, b.Receive(PathSecond, oldStandby, t1.Add(100*time.Millisecond)))
	p := b.Peer(t1.Add(200 * time.Millisecond))
	if p.Role != Active || p.Term != 5 {
		t.Errorf("the older heartbeat decided the role: %+v", p)
	}
	if !p.OnLink || !p.OnSecond {
		t.Errorf("a late heartbeat on the other path still proves that path works: %+v", p)
	}
}

func TestARestartedPeerIsAcceptedOnceItHasHeardThisNodeAndItsOldHeartbeatsAreNot(t *testing.T) {
	a, b := newPair(t)
	handshake(t, a, state(Active, 5), b, state(Standby, 0), now0)
	old := a.Build(state(Active, 5), now0.Add(100*time.Millisecond))
	must(t, b.Receive(PathSecond, a.BuildFor(PathSecond, state(Active, 5), now0.Add(200*time.Millisecond)), now0.Add(200*time.Millisecond)))
	if p := b.Peer(now0.Add(300 * time.Millisecond)); !p.OnSecond {
		t.Fatal("the second path is alive before the restart")
	}
	a2, _ := NewTracker(1, key, 101, dead) // a larger epoch: the process started again
	t1 := now0.Add(time.Second)
	if err := b.Receive(PathLink, a2.Build(state(Standby, 0), t1), t1); err == nil {
		t.Fatal("a later process that has not yet heard this one was taken: a recording of a future epoch would lock the peer out")
	}
	must(t, a2.Receive(PathLink, b.Build(state(Standby, 0), t1), t1))
	t2 := t1.Add(100 * time.Millisecond)
	must(t, b.Receive(PathLink, a2.Build(state(Standby, 0), t2), t2))
	if p := b.Peer(t2); p.Role != Standby || !p.OnLink {
		t.Errorf("%+v", p)
	}
	if p := b.Peer(t2); p.OnSecond {
		t.Errorf("the second path of the earlier process was kept: %+v", p)
	}
	if err := b.Receive(PathSecond, old, t2); err == nil {
		t.Error("a heartbeat of the earlier process was accepted after the new one")
	}
}

func TestADeadPeerIsNotKeptAliveByDrippingRecordedHeartbeats(t *testing.T) {
	a, b := newPair(t)
	handshake(t, a, state(Active, 5), b, state(Standby, 0), now0)
	var recorded [][]byte
	for i := 1; i <= 50; i++ {
		at := now0.Add(time.Duration(i) * time.Second)
		must(t, b.Receive(PathLink, a.Build(state(Active, 5), at), at))
		recorded = append(recorded, a.BuildFor(PathSecond, state(Active, 5), at))
		b.Build(state(Standby, 0), at)
	}
	// the peer dies at +50 s; the attacker drips the recording onto the second path
	for i, m := range recorded {
		at := now0.Add(60*time.Second + time.Duration(i)*1900*time.Millisecond)
		_ = b.Receive(PathSecond, m, at)
		if p := b.Peer(at); p.OnSecond || p.OnLink {
			t.Fatalf("recorded heartbeat %d kept a dead peer alive: %+v", i, p)
		}
	}
}

func TestARecordingIsNotAcceptedByAReceiverThatHasJustRestarted(t *testing.T) {
	a, b := newPair(t)
	handshake(t, a, state(Active, 9), b, state(Standby, 0), now0)
	rec := a.Build(state(Active, 9), now0) // echoes the earlier process of b
	b2, _ := NewTracker(2, key, 201, dead)
	_ = b2.Receive(PathLink, rec, now0.Add(time.Hour))
	if p := b2.Peer(now0.Add(time.Hour)); p.OnLink || p.OnSecond || p.Role != Unknown || p.Fresh {
		t.Errorf("a recording of a dead peer was reported to a node that had just started: %+v", p)
	}
}

func TestARecordingOfAFutureEpochDoesNotLockThePeerOut(t *testing.T) {
	a, b := newPair(t)
	handshake(t, a, state(Active, 5), b, state(Standby, 0), now0)
	future, _ := NewTracker(1, key, 1<<62, dead)
	t1 := now0.Add(time.Second)
	if err := b.Receive(PathLink, future.Build(state(Active, 5), t1), t1); err == nil {
		t.Error("a heartbeat of a future epoch that does not echo this node was taken")
	}
	must(t, b.Receive(PathLink, a.Build(state(Active, 5), t1), t1))
	if p := b.Peer(t1); !p.OnLink || p.Role != Active {
		t.Errorf("the real peer is no longer heard: %+v", p)
	}
	// at a node that has not yet heard its peer, the recording is only tentative: the real heartbeats replace it, in two rounds
	c, _ := NewTracker(2, key, 202, dead)
	var rec []byte
	for i := 0; i < 10; i++ {
		rec = future.Build(state(Standby, 0), t1) // a recording with a high sequence number
	}
	_ = c.Receive(PathLink, rec, t1)
	a3, _ := NewTracker(1, key, 100, dead)
	if err := c.Receive(PathLink, a3.Build(state(Active, 5), t1), t1); err == nil {
		t.Error("an earlier epoch replaced the tentative one before it proved anything")
	}
	must(t, a3.Receive(PathLink, c.Build(state(Standby, 0), t1), t1))
	must(t, c.Receive(PathLink, a3.Build(state(Active, 5), t1), t1))
	must(t, a3.Receive(PathLink, c.Build(state(Standby, 0), t1), t1))
	if p := c.Peer(t1); !p.OnLink || p.Role != Active {
		t.Errorf("a recording of a future epoch kept the real peer out: %+v", p)
	}
}

func TestNextEpochNeverGoesBackOrWraps(t *testing.T) {
	if e := NextEpoch(0, now0); e != uint64(now0.UnixNano()) {
		t.Errorf("%d", e)
	}
	last := uint64(now0.UnixNano())
	if e := NextEpoch(last, now0); e != last+1 {
		t.Errorf("the same instant: %d", e)
	}
	if e := NextEpoch(last+50, now0); e != last+51 {
		t.Errorf("a clock that went back: %d", e)
	}
	if e := NextEpoch(0, time.Time{}); e != 1 {
		t.Errorf("a clock that is not set: %d", e)
	}
	if e := NextEpoch(0, time.Unix(-5, 0)); e != 1 {
		t.Errorf("a clock before 1970: %d", e)
	}
	if e := NextEpoch(^uint64(0), now0); e != ^uint64(0) {
		t.Errorf("the largest epoch wrapped: %d", e)
	}
}

// Fresh: a report is newer than this node's loss of the gateway when the peer echoes a heartbeat this node sent after the loss.
func TestFreshMeansThePeerHeardThisNodeAfterItLostTheGateway(t *testing.T) {
	a, b := newPair(t)
	handshake(t, a, state(Standby, 0), b, state(Standby, 0), now0)
	if !a.Peer(now0).Fresh {
		t.Error("no loss yet: the peer's report is current")
	}
	a.GatewayChanged() // a loses the gateway now
	if a.Peer(now0).Fresh {
		t.Error("the peer's last heartbeat is older than the loss")
	}
	t1 := now0.Add(time.Second)
	must(t, a.Receive(PathLink, b.Build(state(Standby, 0), t1), t1))
	if p := a.Peer(t1); p.Fresh || !p.OnLink {
		t.Errorf("b had not heard a since the loss: %+v", p)
	}
	t2 := now0.Add(2 * time.Second)
	must(t, b.Receive(PathLink, a.Build(state(Active, 5), t2), t2))
	must(t, a.Receive(PathLink, b.Build(state(Standby, 0), t2), t2))
	if !a.Peer(t2).Fresh {
		t.Error("b echoed a heartbeat sent after the loss")
	}
}

// A report that echoes a heartbeat of an earlier process of this node says nothing about a loss that this process has just seen.
func TestFreshIgnoresAnEchoOfAnEarlierProcessOfThisNode(t *testing.T) {
	a, b := newPair(t)
	handshake(t, a, state(Standby, 0), b, state(Standby, 0), now0)
	echoOld := b.Build(state(Standby, 0), now0)
	a2, _ := NewTracker(1, key, 101, dead)
	a2.Build(state(Standby, 0), now0)
	must(t, a2.Receive(PathLink, echoOld, now0))
	if a2.Peer(now0).OnLink {
		t.Error("an echo of the earlier process proved that the peer heard this one")
	}
	a2.GatewayChanged()
	if a2.Peer(now0).Fresh {
		t.Error("an echo of the earlier process counted for the loss of this one")
	}
}

func TestTheFlagsOfTheHeartbeatReachThePeer(t *testing.T) {
	a, b := newPair(t)
	handshake(t, a, State{Role: Standby, Gateway: false, Ready: false, HandedOver: true}, b, state(Standby, 0), now0)
	p := b.Peer(now0)
	if p.Gateway || !p.GatewayKnown || p.Ready || !p.HandedOver || p.Role != Standby {
		t.Errorf("%+v", p)
	}
}

func TestATrackerNeedsAKeyOfTheRightSizeAndAValidNode(t *testing.T) {
	if _, err := NewTracker(1, key[:10], 1, time.Second); err == nil {
		t.Error("a short key")
	}
	if _, err := NewTracker(3, key, 1, time.Second); err == nil {
		t.Error("node 3")
	}
	if _, err := NewTracker(1, key, 1, 0); err == nil {
		t.Error("no dead time")
	}
	if _, err := NewTracker(1, key, 1, 2*time.Hour); err == nil {
		t.Error("a dead time of two hours")
	}
	if _, err := NewTracker(1, make([]byte, KeySize), 1, time.Second); err == nil {
		t.Error("a key of zeros")
	}
	if _, err := NewTracker(1, bytes.Repeat([]byte{7}, KeySize), 1, time.Second); err == nil {
		t.Error("a key of one byte repeated")
	}
}

// The key of the heartbeats is derived from the shared one with a label, so a heartbeat is not valid under the shared key itself.
func TestTheHeartbeatKeyIsDerivedFromTheSharedOne(t *testing.T) {
	a, _ := newPair(t)
	if bytes.Equal(a.key, key) {
		t.Error("the shared key is used as it is")
	}
}

// A heartbeat that echoes a heartbeat sent longer ago than the dead time proves nothing, however late it is delivered.
func TestADelayedEchoOfAnOldHeartbeatProvesNothing(t *testing.T) {
	a, b := newPair(t)
	handshake(t, a, state(Active, 5), b, state(Standby, 0), now0)
	held := b.Build(state(Standby, 0), now0.Add(time.Second)) // echoes a heartbeat sent at now0
	t3 := now0.Add(3 * time.Second)
	a.Build(state(Active, 5), t3)
	must(t, a.Receive(PathLink, held, now0.Add(3500*time.Millisecond)))
	if p := a.Peer(now0.Add(3500 * time.Millisecond)); p.OnSecond || p.OnLink {
		t.Errorf("a delayed echo of an old heartbeat kept the peer alive: %+v", p)
	}
}

// A heartbeat is made for a path: one copied onto the other path is refused there, so a live path cannot vouch for a dead one.
func TestAHeartbeatCopiedOntoTheOtherPathIsRefused(t *testing.T) {
	a, b := newPair(t)
	handshake(t, a, state(Active, 5), b, state(Standby, 0), now0)
	t1 := now0.Add(500 * time.Millisecond)
	must(t, a.Receive(PathLink, b.Build(state(Standby, 0), t1), t1))
	m := a.Build(state(Active, 5), t1) // made for the link
	if err := b.Receive(PathSecond, m, t1); err == nil {
		t.Error("a link heartbeat was accepted on the second path")
	}
	if p := b.Peer(t1); p.OnSecond {
		t.Errorf("%+v", p)
	}
	must(t, b.Receive(PathLink, m, t1))
}

// A delaying attacker gets no more than the dead time after the peer's last heartbeat was made: the path lives from the time the echoed heartbeat was sent.
func TestADelayedLastHeartbeatDoesNotLiveBeyondTheDeadTimeAfterItWasMade(t *testing.T) {
	a, b := newPair(t)
	handshake(t, a, state(Active, 5), b, state(Standby, 0), now0)
	last := a.Build(state(Active, 5), now0.Add(time.Second)) // the peer's last heartbeat, echoing b's from now0; the peer then dies
	late := now0.Add(2 * time.Second)                        // held for a dead time and delivered
	must(t, b.Receive(PathLink, last, late))
	if p := b.Peer(late); !p.OnLink {
		t.Fatalf("not proved at all: %+v", p)
	}
	if p := b.Peer(now0.Add(2500 * time.Millisecond)); p.OnLink {
		t.Errorf("a delayed heartbeat kept a dead peer alive beyond the dead time after it was made: %+v", p)
	}
}

// An injected recording of an earlier process of the peer cannot hold a restart's bootstrap back.
func TestInjectionCannotStallTheBootstrapAfterARestart(t *testing.T) {
	a, b := newPair(t)
	handshake(t, a, state(Active, 5), b, state(Standby, 0), now0)
	old, _ := NewTracker(1, key, 90, dead) // an earlier process of node 1, recorded
	rec := old.Build(state(Active, 1), now0)
	b2, _ := NewTracker(2, key, 201, dead) // node 2 restarts
	for i := 1; i <= 10; i++ {
		at := now0.Add(time.Duration(i) * 100 * time.Millisecond)
		_ = b2.Receive(PathLink, a.Build(state(Active, 5), at), at)
		_ = b2.Receive(PathLink, rec, at) // the injection, each round
		_ = a.Receive(PathLink, b2.Build(state(Standby, 0), at), at)
	}
	end := now0.Add(time.Second)
	if p := b2.Peer(end); !p.OnLink || p.Role != Active || p.Term != 5 {
		t.Errorf("the restarted node never heard its peer: %+v", p)
	}
	if p := a.Peer(end); !p.OnLink || p.Role != Standby {
		t.Errorf("the peer never heard the restarted node: %+v", p)
	}
}

// A peer that lost its stored epoch comes back with a lower one: it is taken once it proves a round trip and the path of the epoch held is no longer alive.
func TestAPeerWithALowerEpochAfterAStateLossIsTakenOnceTheOldPathIsGone(t *testing.T) {
	a, b := newPair(t)
	handshake(t, a, state(Active, 5), b, state(Standby, 0), now0)
	a3, _ := NewTracker(1, key, 50, dead) // re-imaged: the epoch is lower
	t1 := now0.Add(500 * time.Millisecond)
	if err := b.Receive(PathLink, a3.Build(state(Standby, 0), t1), t1); err == nil {
		t.Error("a lower epoch was taken while the path of the epoch held is alive")
	}
	// even a lower epoch that echoes this node is refused while the path of the epoch held is alive (an injected recording could not be told from it)
	must(t, a3.Receive(PathLink, b.Build(state(Standby, 0), t1), t1))
	if err := b.Receive(PathLink, a3.Build(state(Standby, 0), t1), t1); err == nil {
		t.Error("a lower epoch was taken while the path of the epoch held is alive, though it echoed this node")
	}
	t2 := now0.Add(3 * time.Second) // the old path is gone
	must(t, a3.Receive(PathLink, b.Build(state(Standby, 0), t2), t2))
	must(t, b.Receive(PathLink, a3.Build(state(Standby, 0), t2), t2))
	if p := b.Peer(t2); !p.OnLink || p.Role != Standby {
		t.Errorf("the peer that lost its epoch is locked out: %+v", p)
	}
}

// A clock that goes back does not make a lost path alive again.
func TestAClockThatGoesBackDoesNotRevive(t *testing.T) {
	a, b := newPair(t)
	handshake(t, a, state(Active, 5), b, state(Standby, 0), now0)
	if p := b.Peer(now0.Add(10 * time.Second)); p.OnLink {
		t.Fatal("alive after ten seconds")
	}
	if p := b.Peer(now0); p.OnLink {
		t.Errorf("a clock that went back revived a lost path: %+v", p)
	}
}

// The quiesce state of a node goes in its heartbeats (under the MAC), so that the peer can tell an operator's quiesce from a node that merely does not answer.
func TestTheQuiesceStateOfANodeIsInItsHeartbeatAndKnownOnlyWhenItWasSaid(t *testing.T) {
	a, b := newPair(t)
	sa := state(Active, 5)
	sa.Quiesced = true
	handshake(t, a, sa, b, state(Standby, 0), now0)
	p := b.Peer(now0.Add(time.Second))
	if !p.QuiescedKnown || !p.Quiesced {
		t.Errorf("a quiesced active node: %+v", p)
	}
	t1 := now0.Add(time.Second)
	must(t, b.Receive(PathLink, a.Build(state(Active, 5), t1), t1))
	if p := b.Peer(t1); !p.QuiescedKnown || p.Quiesced {
		t.Errorf("resumed: %+v", p)
	}
	// and the other way: a is told of b
	sb := state(Standby, 0)
	sb.Quiesced = true
	must(t, a.Receive(PathLink, b.Build(sb, t1), t1))
	if p := a.Peer(t1); !p.QuiescedKnown || !p.Quiesced || p.Role != Standby {
		t.Errorf("a quiesced standby: %+v", p)
	}
}

func TestAHeartbeatOfAnOlderVersionSaysNothingOfTheQuiesceState(t *testing.T) {
	a, b := newPair(t)
	handshake(t, a, state(Active, 5), b, state(Standby, 0), now0)
	// an older node never set the two flags: re-made without them (and a MAC to fit) it is a heartbeat whose quiesce state is not known
	t1 := now0.Add(time.Second)
	m := a.Build(state(Active, 5), t1)
	m[3] &^= flagQuiesced | flagQuiesceKnown
	copy(m[MessageSize-32:], b.mac(m[:MessageSize-32])) // the key is shared: the test signs as the pair
	must(t, b.Receive(PathLink, m, t1))
	if p := b.Peer(t1); p.QuiescedKnown || p.Quiesced {
		t.Errorf("%+v", p)
	}
	// the flag cannot be changed on the way: the MAC covers it
	m = a.Build(state(Active, 5), t1.Add(time.Second))
	m[3] ^= flagQuiesced
	if err := b.Receive(PathLink, m, t1.Add(time.Second)); err == nil {
		t.Error("a heartbeat with the quiesce flag flipped was accepted")
	}
}

func TestThePathsReportTheirLivenessAndWhenTheyWereLastHeard(t *testing.T) {
	a, b := newPair(t)
	if v := b.Paths(now0); v[PathLink].Heard || v[PathSecond].Heard || v[PathLink].Up || v[PathSecond].Up {
		t.Errorf("nothing heard yet: %+v", v)
	}
	handshake(t, a, state(Active, 5), b, state(Standby, 0), now0)
	t1 := now0.Add(500 * time.Millisecond)
	must(t, b.Receive(PathSecond, a.BuildFor(PathSecond, state(Active, 5), t1), t1)) // heard on the second path (the echo is shared by the paths)
	v := b.Paths(now0.Add(time.Second))
	if !v[PathLink].Heard || !v[PathLink].Up || v[PathLink].Ago != time.Second {
		t.Errorf("link: %+v", v[PathLink])
	}
	if !v[PathSecond].Heard || !v[PathSecond].Up || v[PathSecond].Ago != 500*time.Millisecond {
		t.Errorf("second: %+v", v[PathSecond])
	}
	// silent for longer than the dead time: not up, still heard once
	v = b.Paths(now0.Add(5 * time.Second))
	if v[PathLink].Up || !v[PathLink].Heard || v[PathLink].Ago != 5*time.Second {
		t.Errorf("silent link: %+v", v[PathLink])
	}
}
