// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

type fakePeers struct {
	p           Peer
	gatewayLost int
	paths       [2]PathView
}

func (f *fakePeers) Paths(time.Time) [2]PathView { return f.paths }

func (f *fakePeers) Peer(time.Time) Peer { return f.p }
func (f *fakePeers) GatewayChanged()     { f.gatewayLost++ }

type fakeVIP struct {
	log        *[]string
	takeErr    error
	releaseErr error
	held       bool
	partial    bool // some, not all, of the addresses are on (a rollback or a release that failed half way)
	partialRel bool // a failing release leaves part of the set on
	partialTk  bool // a failing take leaves part of the set on
}

func (f *fakeVIP) Take(context.Context) error {
	*f.log = append(*f.log, "take")
	switch {
	case f.takeErr == nil || errors.Is(f.takeErr, ErrAnnounce):
		f.held, f.partial = true, false
	case f.partialTk:
		f.partial = true
	}
	return f.takeErr
}

func (f *fakeVIP) Release(context.Context) error {
	*f.log = append(*f.log, "release")
	switch {
	case f.releaseErr == nil:
		f.held, f.partial = false, false
	case f.partialRel:
		f.held, f.partial = false, true
	}
	return f.releaseErr
}

func (f *fakeVIP) Present(context.Context) (int, int, error) {
	switch {
	case f.held:
		return 2, 2, nil
	case f.partial:
		return 1, 2, nil
	}
	return 0, 2, nil
}

type fakeAlarms struct {
	conds []alarm.Condition
	err   error
	syncs int
}

func (f *fakeAlarms) Sync(_ []string, c []alarm.Condition) error {
	f.conds = c
	f.syncs++
	return f.err
}
func (f *fakeAlarms) has(id string) bool {
	for _, c := range f.conds {
		if c.ID == id {
			return true
		}
	}
	return false
}

// fakeMemory is the record of the pair: the rigs are pairs that formed before, as the nodes of a site are.
type fakeMemory struct {
	formed bool
	proved [2]bool
	err    error
	kept   int
}

func (m *fakeMemory) Formed() bool { return m.formed }
func (m *fakeMemory) Why() string  { return "there is no record" }
func (m *fakeMemory) Stale() bool  { return false }
func (m *fakeMemory) Forget()      { m.formed, m.proved = false, [2]bool{} }
func (m *fakeMemory) Proved() [2]bool {
	if m.formed {
		return [2]bool{true, true}
	}
	return m.proved
}

func (m *fakeMemory) Keep(heard [2]bool) error {
	if m.err == nil {
		m.proved[0], m.proved[1] = m.proved[0] || heard[0], m.proved[1] || heard[1]
		m.formed = m.formed || m.proved[0] && m.proved[1]
		m.kept++
	}
	return m.err
}

type rig struct {
	n     *Node
	peers *fakePeers
	vip   *fakeVIP
	al    *fakeAlarms
	log   []string
	now   time.Time
	gw    bool
}

func newRig(t *testing.T, id int) *rig {
	t.Helper()
	r := &rig{peers: &fakePeers{}, al: &fakeAlarms{}, now: time.Unix(1000, 0), gw: true}
	r.vip = &fakeVIP{log: &r.log}
	r.n = &Node{ID: id, PeerID: 3 - id, Peers: r.peers, VIP: r.vip, Alarms: r.al, Dead: 3 * time.Second, HoldDownFor: 5 * time.Second,
		Gateway: func(context.Context) bool { return r.gw }, Now: func() time.Time { return r.now }, Policy: HoldOnFenceFailure, Memory: &fakeMemory{formed: true}}
	if err := r.n.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return r
}

// step runs a cycle after the clock moved on by d.
func (r *rig) step(d time.Duration) error {
	r.now = r.now.Add(d)
	return r.n.Step(context.Background())
}

func (r *rig) settle() { _ = r.step(4 * time.Second) } // past the dead time with nothing to act on

func seenStandby() Peer {
	return Peer{OnLink: true, OnSecond: true, Role: Standby, Gateway: true, GatewayKnown: true, Ready: true, Fresh: true}
}

func TestAStartReleasesTheAddressesAndIsAStandby(t *testing.T) {
	r := newRig(t, 1)
	if len(r.log) != 1 || r.log[0] != "release" || r.n.State().Role != Standby {
		t.Errorf("%v %v", r.log, r.n.State())
	}
	n := &Node{ID: 1, PeerID: 2, VIP: &fakeVIP{log: &r.log, releaseErr: errors.New("x")}, Peers: r.peers, Alarms: r.al, Gateway: func(context.Context) bool { return true }, Now: time.Now, Dead: time.Second}
	if err := n.Start(context.Background()); err == nil {
		t.Error("a node that could not release its addresses started")
	}
	if err := n.Step(context.Background()); err == nil {
		t.Error("a node that did not start took a step")
	}
}

func TestNothingIsDoneBeforeTheDeadTimeHasPassed(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	_ = r.step(time.Second)
	if r.n.State().Role != Standby || len(r.log) != 1 {
		t.Errorf("acted too soon: %v", r.log)
	}
}

func TestTwoStandbysTheLowerIDTakesTheAddress(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	s := r.n.State()
	if s.Role != Active || s.Term != 1 || r.log[len(r.log)-1] != "take" {
		t.Errorf("%v %v", s, r.log)
	}
	if !r.al.has("ha.failover") {
		t.Error("no failover alarm")
	}
	h := newRig(t, 2)
	h.peers.p = seenStandby()
	h.settle()
	if h.n.State().Role != Standby {
		t.Error("the higher id took the address from a standby that will")
	}
}

func TestTheTermIsOneAboveTheHighestSeen(t *testing.T) {
	r := newRig(t, 1)
	p := seenStandby()
	p.Term = 7
	r.peers.p = p
	r.settle()
	if got := r.n.State().Term; got != 8 {
		t.Errorf("term %d", got)
	}
}

func silentRig(t *testing.T, mk func(*rig) func(context.Context) error, policy FencePolicy) *rig {
	r := newRig(t, 1)
	if mk != nil {
		r.n.Fence = mk(r)
	}
	r.n.Policy = policy
	r.n.Dead = 3 * time.Second
	r.peers.p = seenStandby()
	_ = r.step(time.Second) // the peer is heard once
	r.peers.p = Peer{}      // then it is silent
	r.settle()
	return r
}

func TestASilentPeerIsFencedBeforeTheTakeover(t *testing.T) {
	r := silentRig(t, func(r *rig) func(context.Context) error {
		return func(context.Context) error { r.log = append(r.log, "fence"); return nil }
	}, HoldOnFenceFailure)
	got := strings.Join(r.log, ",")
	if got != "release,fence,take" || r.n.State().Role != Active {
		t.Errorf("%s %v", got, r.n.State())
	}
	if !r.al.has("ha.failover") {
		t.Error("no failover alarm")
	}
}

func TestAFailedFenceHoldsOrPromotesAsTheSiteDecided(t *testing.T) {
	fails := func(*rig) func(context.Context) error { return func(context.Context) error { return errors.New("no") } }
	r := silentRig(t, fails, HoldOnFenceFailure)
	if r.n.State().Role != Standby || !r.al.has("ha.fence.failed") || !r.al.has("ha.fence.hold") {
		t.Errorf("%v %v", r.n.State(), r.al.conds)
	}
	for _, e := range r.log {
		if e == "take" {
			t.Error("took the address without a fence")
		}
	}
	p := silentRig(t, fails, PromoteOnFenceFailure)
	if p.n.State().Role != Active {
		t.Error("the site chose to promote")
	}
	u := silentRig(t, fails, PolicyUnset)
	if u.n.State().Role != Standby {
		t.Error("an unset policy promoted")
	}
}

func TestAFenceIsNotTriedAgainForTheSameLossOfThePeerButIsForTheNext(t *testing.T) {
	calls := 0
	r := silentRig(t, func(*rig) func(context.Context) error {
		return func(context.Context) error { calls++; return errors.New("no") }
	}, HoldOnFenceFailure)
	_ = r.step(time.Second)
	_ = r.step(time.Second)
	if calls != 1 {
		t.Errorf("%d fences for one loss", calls)
	}
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 1, Gateway: true, GatewayKnown: true} // the peer is back, and active
	_ = r.step(time.Second)
	_ = r.step(4 * time.Second) // for longer than the dead time
	r.peers.p = Peer{}
	_ = r.step(5 * time.Second)
	if calls != 2 {
		t.Errorf("%d fences after the second loss", calls)
	}
}

func TestNoFenceConfiguredWaitsAndAlarms(t *testing.T) {
	r := silentRig(t, nil, HoldOnFenceFailure)
	if r.n.State().Role != Standby || !r.al.has("ha.fence.hold") || !r.al.has("ha.peer.lost") {
		t.Errorf("%v %v", r.n.State(), r.al.conds)
	}
}

func TestAFailedTakeStaysAStandbyAndSaysSo(t *testing.T) {
	r := newRig(t, 1)
	r.vip.takeErr = errors.New("no address")
	r.peers.p = seenStandby()
	if err := r.step(4 * time.Second); err == nil {
		t.Error("no error")
	}
	if r.n.State().Role != Standby || r.al.has("ha.failover") {
		t.Errorf("%v", r.n.State())
	}
}

func TestAnActiveNodeThatSeesAnActivePeerOfAHigherTermGivesWay(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle() // active, term 1
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 5, Gateway: true, GatewayKnown: true}
	_ = r.step(time.Second)
	if r.n.State().Role != Standby || r.log[len(r.log)-1] != "release" || !r.al.has("ha.split.brain") {
		t.Errorf("%v %v %v", r.n.State(), r.log, r.al.conds)
	}
}

func TestAnActiveNodeThatLosesTheGatewayHandsOverToAStandbyThatHasIt(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.gw = false
	r.peers.p = seenStandby()
	_ = r.step(6 * time.Second)
	if r.peers.gatewayLost != 1 || !r.al.has("ha.gateway.lost") {
		t.Errorf("lost %d %v", r.peers.gatewayLost, r.al.conds)
	}
	if r.n.State().Role != Standby || !r.n.State().HandedOver {
		t.Errorf("%v", r.n.State())
	}
}

func TestAHandedOverNodeTakesTheRoleBackWhenThePeerLosesTheGatewayToo(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.gw = false
	_ = r.step(6 * time.Second) // hands over
	r.gw = true
	p := seenStandby()
	p.Gateway = false
	r.peers.p = p
	_ = r.step(time.Second)
	if r.n.State().Role != Active || r.n.State().HandedOver {
		t.Errorf("%v", r.n.State())
	}
	found := false
	for _, c := range r.al.conds {
		if c.ID == "ha.failover" && strings.HasSuffix(c.Detail, "this node takes the role back: the peer did not take it, and says that it has no gateway either") {
			found = true
		}
	}
	if !found {
		t.Errorf("the failover alarm does not say it is a take-back: %v", r.al.conds)
	}
}

func TestTheStateIsWhatTheHeartbeatSays(t *testing.T) {
	r := newRig(t, 1)
	if s := r.n.State(); s.Ready || s.Role != Standby || !s.Gateway {
		t.Errorf("%v", s)
	}
	r.peers.p = seenStandby()
	r.settle()
	if s := r.n.State(); !s.Ready || s.Role != Active {
		t.Errorf("%v", s)
	}
	r.gw = false
	r.peers.p = Peer{}
	_ = r.step(time.Second)
	if s := r.n.State(); s.Gateway {
		t.Errorf("%v", s)
	}
}

func TestOneLostPathIsAMinorAlarmAndABothLostPeerAMajorOne(t *testing.T) {
	r := newRig(t, 1)
	p := seenStandby()
	p.OnSecond = false
	r.peers.p = p
	r.settle()
	if !r.al.has("ha.path.lost") || r.al.has("ha.peer.lost") {
		t.Errorf("%v", r.al.conds)
	}
	r.peers.p = seenStandby()
	_ = r.step(time.Second)
	if r.al.has("ha.path.lost") {
		t.Errorf("the alarm stayed: %v", r.al.conds)
	}
}

func TestTheHighestTermSeenCountsEvenAfterTheNodeGaveWay(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 5, Gateway: true, GatewayKnown: true}
	_ = r.step(time.Second)
	if r.n.State().HandedOver {
		t.Error("a split brain is not a hand-over")
	}
	r.peers.p = seenStandby() // the peer stepped down too
	_ = r.step(10 * time.Second)
	if s := r.n.State(); s.Role != Active || s.Term != 6 {
		t.Errorf("%v", s)
	}
}

func TestTheHigherIDWaitsForAPeerThatWasNeverHeard(t *testing.T) {
	r := newRig(t, 2)
	r.n.Fence = func(context.Context) error { r.log = append(r.log, "fence"); return nil }
	_ = r.step(0)
	_ = r.step(4 * time.Second) // settled, but the grace has not passed
	if len(r.log) != 1 {
		t.Errorf("acted before the grace: %v", r.log)
	}
	_ = r.step(3*time.Second + fenceTotalTime)
	if r.n.State().Role != Active {
		t.Errorf("did not act after the grace: %v", r.log)
	}
}

func TestANodeThatJustChangedRoleDoesNotHandOver(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle() // active now
	r.gw = false
	_ = r.step(time.Second) // inside the hold-down
	if r.n.State().Role != Active {
		t.Error("handed over inside the hold-down")
	}
	_ = r.step(10 * time.Second)
	if r.n.State().Role != Standby {
		t.Error("never handed over")
	}
}

func TestAFailedReleaseIsRetried(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.vip.releaseErr = errors.New("busy")
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 5, Gateway: true, GatewayKnown: true}
	if err := r.step(time.Second); err == nil || r.n.State().Role != Standby {
		t.Errorf("%v %v", err, r.n.State())
	}
	before := len(r.log)
	r.vip.releaseErr = nil
	_ = r.step(time.Second)
	if len(r.log) != before+1 || r.log[before] != "release" {
		t.Errorf("not retried: %v", r.log)
	}
	n := len(r.log)
	_ = r.step(time.Second)
	if len(r.log) != n {
		t.Error("retried after it worked")
	}
}

func TestTheWinnerOfASplitBrainAlarmsToo(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 0, Gateway: true, GatewayKnown: true}
	_ = r.step(time.Second)
	if r.n.State().Role != Active || !r.al.has("ha.split.brain") {
		t.Errorf("%v %v", r.n.State(), r.al.conds)
	}
}

func TestReadyOnlyWhenSettledAndTheGatewayAnswers(t *testing.T) {
	r := newRig(t, 2)
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 1, Gateway: true, GatewayKnown: true}
	_ = r.step(time.Second)
	if r.n.State().Ready || r.al.has("ha.peer.lost") {
		t.Error("ready or alarming before the dead time")
	}
	_ = r.step(5 * time.Second)
	if !r.n.State().Ready {
		t.Error("not ready")
	}
	r.gw = false
	_ = r.step(time.Second)
	if r.n.State().Ready {
		t.Error("ready without the gateway")
	}
}

func TestAPeerLostBeforeTheDeadTimeIsNotAnAlarmYet(t *testing.T) {
	r := newRig(t, 1)
	_ = r.step(time.Second)
	if r.al.has("ha.peer.lost") {
		t.Error("alarmed at once")
	}
	_ = r.step(5 * time.Second)
	if !r.al.has("ha.peer.lost") {
		t.Error("no alarm after the dead time")
	}
}

func TestTheFailoverAlarmEnds(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	if !r.al.has("ha.failover") {
		t.Fatal("no alarm")
	}
	_ = r.step(noticeFor + time.Second)
	if r.al.has("ha.failover") {
		t.Error("the alarm never ends")
	}
}

func TestAnAnnouncementThatFailedLeavesTheNodeActiveAndSaysSo(t *testing.T) {
	r := newRig(t, 1)
	r.vip.takeErr = ErrAnnounce
	r.peers.p = seenStandby()
	if err := r.step(4 * time.Second); err == nil {
		t.Error("no error")
	}
	if r.n.State().Role != Active {
		t.Error("the addresses are held: the node is active")
	}
}

func TestANodeThatIsNotSetUpDoesNotStart(t *testing.T) {
	r := newRig(t, 1)
	mk := func() *Node {
		return &Node{ID: 1, PeerID: 2, Peers: r.peers, VIP: r.vip, Alarms: r.al, Gateway: func(context.Context) bool { return true }, Now: time.Now, Dead: time.Second}
	}
	if err := mk().Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	n := mk()
	n.PeerID = n.ID
	if err := n.Start(context.Background()); err == nil {
		t.Error("equal ids started")
	}
	n = mk()
	n.Dead = 0
	if err := n.Start(context.Background()); err == nil {
		t.Error("no dead time started")
	}
}

// A release that was still to be retried must not strip the addresses from a node that has become active since.
func TestAPendingReleaseDoesNotSurviveAPromote(t *testing.T) {
	r := newRig(t, 1)
	r.n.Fence = func(context.Context) error { return nil }
	r.peers.p = seenStandby()
	r.settle()
	r.vip.releaseErr = errors.New("busy")
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 5, Gateway: true, GatewayKnown: true}
	_ = r.step(time.Second) // gives way, the release fails
	if !r.al.has("ha.release.failed") {
		t.Error("no alarm for a release that failed")
	}
	r.peers.p = Peer{}
	_ = r.step(10 * time.Second) // the peer is silent: fence, take over
	r.vip.releaseErr = nil
	_ = r.step(time.Second)
	_ = r.step(time.Second)
	if r.n.State().Role != Active || !r.vip.held {
		t.Errorf("the active node lost its addresses: %v held=%v %v", r.n.State(), r.vip.held, r.log)
	}
	if r.al.has("ha.release.failed") {
		t.Error("the alarm stayed")
	}
}

// A peer that comes back while the fence runs is looked at again before the node decides.
func TestAPeerThatComesBackDuringTheFenceIsNotTakenOverFrom(t *testing.T) {
	r := silentRig(t, func(r *rig) func(context.Context) error {
		return func(context.Context) error {
			r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 5, Gateway: true, GatewayKnown: true}
			return errors.New("no")
		}
	}, PromoteOnFenceFailure)
	if r.n.State().Role != Standby {
		t.Errorf("took over from an active peer: %v", r.n.State())
	}
	for _, e := range r.log {
		if e == "take" {
			t.Error("took the addresses")
		}
	}
}

// A fence can take most of a minute. When it fails, "promote" takes the peer for dead: not on the word of a gateway asked before the fence.
func TestAGatewayLostDuringAFailedFenceIsSeenBeforeTheNodePromotes(t *testing.T) {
	r := silentRig(t, func(r *rig) func(context.Context) error {
		return func(context.Context) error {
			r.gw = false
			return errors.New("the peer stays on")
		}
	}, PromoteOnFenceFailure)
	if s := r.n.State(); s.Role != Standby || s.Gateway {
		t.Errorf("took over without a gateway: %v", s)
	}
	if !r.al.has("ha.gateway.lost") {
		t.Error("no alarm for the gateway")
	}
	for _, e := range r.log {
		if e == "take" {
			t.Error("took the addresses")
		}
	}
	r.gw = true
	for range 10 {
		_ = r.step(time.Second)
	}
	if r.n.State().Role != Active {
		t.Errorf("does not take over with the gateway back: %v", r.n.State())
	}
}

func TestTheNodeSaysItIsPromotingWhileItFences(t *testing.T) {
	var during State
	silentRig(t, func(r *rig) func(context.Context) error {
		return func(context.Context) error { during = r.n.State(); return nil }
	}, HoldOnFenceFailure)
	if during.Role != Promoting || during.Ready {
		t.Errorf("%v", during)
	}
}

func TestTheFenceDoesNotStopWithTheContextOfTheStep(t *testing.T) {
	r := newRig(t, 1)
	ctx, cancel := context.WithCancel(context.Background())
	var fenceCtxErr error
	r.n.Fence = func(c context.Context) error {
		cancel() // the service is stopped while the fence runs
		fenceCtxErr = c.Err()
		return nil
	}
	r.peers.p = seenStandby()
	_ = r.step(time.Second)
	r.peers.p = Peer{}
	r.now = r.now.Add(4 * time.Second)
	_ = r.n.Step(ctx)
	if fenceCtxErr != nil {
		t.Errorf("the fence was cut short: %v", fenceCtxErr)
	}
}

func TestHandedOverEndsWhenAnActivePeerOfAHigherTermIsSeen(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.gw = false
	_ = r.step(10 * time.Second) // hands over
	if !r.n.State().HandedOver {
		t.Fatal("did not hand over")
	}
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 2, Gateway: true, GatewayKnown: true}
	_ = r.step(time.Second)
	if r.n.State().HandedOver {
		t.Error("still says it handed over although the peer is active")
	}
	r.gw = true
	r.peers.p = seenStandby() // the peer restarted as a standby
	_ = r.step(10 * time.Second)
	if r.n.State().HandedOver {
		t.Error("flag came back")
	}
}

func TestAHandOverWhoseReleaseFailsIsNotPublishedAsDone(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.vip.releaseErr = errors.New("busy")
	r.gw = false
	if err := r.step(10 * time.Second); err == nil {
		t.Error("no error")
	}
	if s := r.n.State(); s.Role != Active || s.HandedOver {
		t.Errorf("%v: the addresses are still held, so the node is still active", s)
	}
	r.vip.releaseErr = nil
	_ = r.step(checkHeldEvery)
	if s := r.n.State(); s.Role != Standby || !s.HandedOver {
		t.Errorf("%v", s)
	}
}

func TestAnAnnouncementThatFailedIsTriedAgainAndAnAddressThatWentIsTakenAgain(t *testing.T) {
	r := newRig(t, 1)
	r.vip.takeErr = ErrAnnounce
	r.peers.p = seenStandby()
	_ = r.step(4 * time.Second)
	n := len(r.log)
	r.vip.takeErr = nil
	_ = r.step(time.Second)
	if len(r.log) != n+1 || r.log[n] != "take" {
		t.Errorf("the announcement was not retried: %v", r.log)
	}
	n = len(r.log)
	_ = r.step(time.Second)
	if len(r.log) != n {
		t.Errorf("took again with nothing to do: %v", r.log)
	}
	r.vip.held = false // the addresses went (someone ran ip addr del)
	_ = r.step(checkHeldEvery)
	if r.log[len(r.log)-1] != "take" || !r.vip.held {
		t.Errorf("a missing address was not taken again: %v", r.log)
	}
	// a standby that holds an address lets it go
	s := newRig(t, 2)
	s.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 1, Gateway: true, GatewayKnown: true}
	s.vip.held = true
	_ = s.step(checkHeldEvery)
	if s.vip.held {
		t.Error("a standby kept an address")
	}
}

func TestTheNodeUsesTheTimeAfterTheGatewayProbe(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.n.Gateway = func(context.Context) bool { r.now = r.now.Add(4 * time.Second); return true }
	_ = r.n.Step(context.Background())
	if r.n.State().Role != Active {
		t.Error("the time of the step was read before a probe that took the dead time")
	}
}

func TestAnAlarmThatCannotBeSyncedIsReported(t *testing.T) {
	r := newRig(t, 1)
	r.al.err = errors.New("disk full")
	if err := r.step(time.Second); err == nil {
		t.Error("the error was dropped")
	}
}

func TestStateCanBeReadWhileAFenceRuns(t *testing.T) {
	block := make(chan struct{})
	r := silentRig(t, nil, HoldOnFenceFailure)
	r.n.Fence = func(context.Context) error { <-block; return nil }
	r.n.fence, r.n.fenceFor = FenceNotTried, r.n.episode
	done := make(chan struct{})
	go func() { _ = r.step(time.Second); close(done) }()
	for i := 0; i < 1000; i++ {
		_ = r.n.State()
	}
	close(block)
	<-done
}

func TestHandedOverStaysWhenTheActivePeerHasNotAHigherTerm(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.gw = false
	_ = r.step(10 * time.Second) // hands over; it held term 1
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 1, Gateway: true, GatewayKnown: true}
	_ = r.step(time.Second)
	if !r.n.State().HandedOver {
		t.Error("an active peer of the term this node held ended the hand-over")
	}
}

func TestAHandOverThatCannotReleaseIsAlarmed(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.vip.releaseErr = errors.New("busy")
	r.gw = false
	_ = r.step(10 * time.Second)
	if !r.al.has("ha.release.failed") {
		t.Error("no alarm for a hand-over that cannot release")
	}
}

func TestAnAnnouncementErrorAfterAPendingReleaseStillEndsTheAlarm(t *testing.T) {
	r := newRig(t, 1)
	r.n.Fence = func(context.Context) error { return nil }
	r.peers.p = seenStandby()
	r.settle()
	r.vip.releaseErr = errors.New("busy")
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 5, Gateway: true, GatewayKnown: true}
	_ = r.step(time.Second)
	r.vip.takeErr = ErrAnnounce
	r.peers.p = Peer{}
	_ = r.step(10 * time.Second)
	if r.al.has("ha.release.failed") || r.n.State().Role != Active {
		t.Errorf("%v %v", r.n.State(), r.al.conds)
	}
}

// A failed take that left part of the set on a standby must be cleaned up and alarmed, or the peer may take an address that is still on this node.
func TestAStandbyThatHoldsPartOfTheAddressesLetsThemGo(t *testing.T) {
	r := newRig(t, 1)
	r.vip.takeErr, r.vip.partialTk = errors.New("add failed"), true
	r.peers.p = seenStandby()
	_ = r.step(4 * time.Second) // the take fails and leaves one address
	if !r.vip.partial || r.n.State().Role != Standby {
		t.Fatalf("%v %v", r.vip.partial, r.n.State())
	}
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 1, Gateway: true, GatewayKnown: true}
	r.vip.releaseErr, r.vip.partialRel = errors.New("busy"), true
	_ = r.step(time.Second)
	if !r.al.has("ha.release.failed") {
		t.Errorf("no alarm for an address that cannot be removed: %v", r.al.conds)
	}
	r.vip.releaseErr = nil
	_ = r.step(time.Second)
	if r.vip.partial || r.al.has("ha.release.failed") {
		t.Errorf("the address stayed: %v %v", r.vip.partial, r.al.conds)
	}
}

func TestAStandbyThatFindsPartOfTheAddressesOnItLetsThemGo(t *testing.T) {
	r := newRig(t, 2)
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 1, Gateway: true, GatewayKnown: true}
	r.vip.partial = true
	_ = r.step(checkHeldEvery)
	if r.vip.partial {
		t.Error("a standby kept part of the set")
	}
}

func TestAnActiveNodeThatHoldsPartOfTheAddressesTakesAllOfThem(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.vip.held, r.vip.partial = false, true
	_ = r.step(checkHeldEvery)
	if !r.vip.held {
		t.Error("not all taken")
	}
}

// A hand-over whose release fails is given up for a while with the whole set back on, and says so; it does not take addresses off and on every second.
func TestAHandOverThatFailsHalfWayPutsTheSetBackAndTriesAgainLater(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.vip.releaseErr, r.vip.partialRel = errors.New("busy"), true
	r.gw = false
	_ = r.step(10 * time.Second)
	if r.n.State().Role != Active || !r.vip.held {
		t.Fatalf("%v %v", r.n.State(), r.vip.held)
	}
	if !r.al.has("ha.release.failed") {
		t.Errorf("no alarm: %v", r.al.conds)
	}
	n := len(r.log)
	for i := 0; i < 5; i++ {
		_ = r.step(time.Second)
	}
	if len(r.log) != n {
		t.Errorf("addresses were moved again within the pause: %v", r.log[n:])
	}
	r.vip.releaseErr = nil
	_ = r.step(checkHeldEvery)
	if r.n.State().Role != Standby || r.al.has("ha.release.failed") {
		t.Errorf("%v %v", r.n.State(), r.al.conds)
	}
}

// A peer that is seen for a moment between two silences is the same loss: it is not fenced again.
func TestAFlappingPeerIsNotFencedOnEveryFlap(t *testing.T) {
	calls := 0
	r := silentRig(t, func(*rig) func(context.Context) error {
		return func(context.Context) error { calls++; return errors.New("no") }
	}, HoldOnFenceFailure)
	for i := 0; i < 5; i++ {
		r.peers.p = Peer{OnLink: true, Role: Active, Term: 1, Gateway: true, GatewayKnown: true}
		_ = r.step(500 * time.Millisecond)
		r.peers.p = Peer{}
		_ = r.step(500 * time.Millisecond)
	}
	if calls != 1 {
		t.Errorf("%d fences", calls)
	}
}

func TestTheHandOverAlarmEndsWhenTheCauseGoes(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.vip.releaseErr = errors.New("busy")
	r.gw = false
	_ = r.step(10 * time.Second)
	if !r.al.has("ha.release.failed") {
		t.Fatal("no alarm")
	}
	r.gw = true // the gateway is back: no hand-over is wanted any more
	_ = r.step(checkHeldEvery)
	if r.al.has("ha.release.failed") {
		t.Errorf("the alarm stayed: %v", r.al.conds)
	}
}

func TestALossRightAfterTheFirstSightingOfThePeerIsALoss(t *testing.T) {
	calls := 0
	r := newRig(t, 1)
	r.n.Fence = func(context.Context) error { calls++; return errors.New("no") }
	r.peers.p = Peer{OnLink: true, Role: Active, Term: 1, Gateway: true, GatewayKnown: true}
	_ = r.step(time.Second)
	r.peers.p = Peer{}
	_ = r.step(time.Second) // seen for a second only, then silent: not settled yet
	_ = r.step(4 * time.Second)
	if calls != 1 {
		t.Errorf("%d fences", calls)
	}
}

func TestASecondLossAfterALongSightingIsAnotherLoss(t *testing.T) {
	calls := 0
	r := silentRig(t, func(*rig) func(context.Context) error {
		return func(context.Context) error { calls++; return errors.New("no") }
	}, HoldOnFenceFailure)
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 1, Gateway: true, GatewayKnown: true}
	for i := 0; i < 8; i++ { // seen without a gap for much longer than the dead time, in steps shorter than it
		_ = r.step(time.Second)
	}
	r.peers.p = Peer{}
	_ = r.step(time.Second)
	if calls != 2 {
		t.Errorf("%d fences", calls)
	}
}

// The real tracker keeps a path alive for the dead time after the last heartbeat: a peer that sends one heartbeat is seen for that long.
type tailPeers struct {
	last time.Time
	dead time.Duration
	p    Peer
}

func (f *tailPeers) Peer(now time.Time) Peer {
	if f.last.IsZero() || now.Sub(f.last) > f.dead {
		return Peer{}
	}
	return f.p
}
func (f *tailPeers) GatewayChanged() {}

func TestAFlappingPeerWithTheTrackersTailIsNotFencedOnEveryFlap(t *testing.T) {
	calls := 0
	r := newRig(t, 1)
	tp := &tailPeers{dead: r.n.Dead, p: Peer{OnLink: true, Role: Active, Term: 1, Gateway: true, GatewayKnown: true}}
	r.n.Peers = tp
	r.n.Fence = func(context.Context) error { calls++; return errors.New("no") }
	_ = r.step(5 * time.Second) // silent from the start: one fence
	for i := 0; i < 5; i++ {
		tp.last = r.now // one heartbeat
		for j := 0; j < 5; j++ {
			_ = r.step(time.Second) // seen for the dead time, then silent again
		}
	}
	if calls != 1 {
		t.Errorf("%d fences", calls)
	}
}

// "Confirmed powered off" is no longer true once the peer has been heard.
func TestAFenceThatSucceededIsNotReusedAfterThePeerWasSeenAlive(t *testing.T) {
	calls := 0
	r := newRig(t, 1)
	r.n.Fence = func(context.Context) error { calls++; return nil }
	r.vip.takeErr = errors.New("no address")
	r.peers.p = seenStandby()
	_ = r.step(time.Second)
	r.peers.p = Peer{}
	_ = r.step(4 * time.Second) // fence done, the take fails
	if calls != 1 || r.n.State().Role != Standby {
		t.Fatalf("%d %v", calls, r.n.State())
	}
	r.vip.takeErr = nil
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 1, Gateway: true, GatewayKnown: true} // it booted
	_ = r.step(time.Second)
	r.peers.p = Peer{}
	_ = r.step(time.Second)
	if calls != 2 {
		t.Errorf("%d fences: the old one was reused", calls)
	}
}

// The peer may not have heard of a hand-over that the last step made: a stop that says nothing of it leaves the peer waiting, and then fencing.
func TestStopJustAfterAHandOverStillSaysIt(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.gw = false
	_ = r.step(10 * time.Second) // handed over: a standby now
	r.log = nil
	if err := r.n.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(r.log) != 1 || r.log[0] != "release" || !r.n.State().HandedOver || r.n.State().Role != Standby || r.n.State().Ready {
		t.Errorf("%v %v", r.log, r.n.State())
	}
	// not when an address may still be on
	r = newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.gw = false
	_ = r.step(10 * time.Second)
	r.vip.releaseErr = errors.New("busy")
	if err := r.n.Stop(context.Background()); err == nil || r.n.State().HandedOver {
		t.Errorf("%v %v", err, r.n.State())
	}
	// a standby that handed nothing over says nothing
	r = newRig(t, 1)
	if err := r.n.Stop(context.Background()); err != nil || r.n.State().HandedOver {
		t.Errorf("%v %v", err, r.n.State())
	}
	// a node that did not start has nothing to give up
	n := &Node{ID: 1, PeerID: 2, VIP: r.vip}
	r.log = nil
	if err := n.Stop(context.Background()); err != nil || len(r.log) != 0 {
		t.Errorf("%v %v", err, r.log)
	}
}

func TestStopOfTheActiveNodeIsAHandOver(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	if err := r.n.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := r.n.State(); s.Role != Standby || !s.HandedOver || s.Ready || s.Term != 1 {
		t.Errorf("%v", s)
	}
}

func TestStopOfTheActiveNodeThatCannotReleaseStaysActive(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.vip.releaseErr = errors.New("busy")
	if err := r.n.Stop(context.Background()); err == nil {
		t.Fatal("no error")
	}
	if s := r.n.State(); s.Role != Active || s.HandedOver {
		t.Errorf("%v: it still holds the addresses", s)
	}
}

func TestStopTwiceIsHarmless(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	_ = r.n.Stop(context.Background())
	if err := r.n.Stop(context.Background()); err != nil {
		t.Errorf("%v", err)
	}
	if s := r.n.State(); s.Role != Standby {
		t.Errorf("%v", s)
	}
}

func TestAStepOnACancelledContextDoesNothing(t *testing.T) {
	r := newRig(t, 1)
	probes := 0
	r.n.Gateway = func(context.Context) bool { probes++; return false }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := r.n.Step(ctx); err == nil || probes != 0 {
		t.Errorf("%v %d", err, probes)
	}
}

func TestAFenceThatFailedIsLoggedOnceForTheLossOfThePeerWithOneLine(t *testing.T) {
	var lines []string
	r2 := newRig(t, 1)
	r2.n.Logf = func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }
	r2.n.Fence = func(context.Context) error { return errors.New("the BMC\nsaid no") }
	r2.peers.p = seenStandby()
	_ = r2.step(time.Second)
	r2.peers.p = Peer{}
	_ = r2.step(4 * time.Second)
	_ = r2.step(time.Second)
	_ = r2.step(time.Second)
	if len(lines) != 1 || strings.ContainsAny(lines[0], "\n\r") || !strings.Contains(lines[0], "said no") {
		t.Errorf("%q", lines)
	}
}

func TestAStopWhoseReleaseFailsIsRetriedByTheNextStep(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 9, Gateway: true, GatewayKnown: true}
	r.settle() // a standby, and the peer is active
	r.vip.releaseErr = errors.New("busy")
	if err := r.n.Stop(context.Background()); err == nil {
		t.Fatal("no error")
	}
	r.log = nil
	r.vip.releaseErr = nil
	_ = r.step(time.Second)
	if len(r.log) == 0 || r.log[0] != "release" {
		t.Errorf("not retried: %v", r.log)
	}
}

func TestANodeIsStartedOnce(t *testing.T) {
	r := newRig(t, 1)
	if err := r.n.Start(context.Background()); err == nil {
		t.Error("a second start was accepted")
	}
}

func TestASecondStopKeepsTheHandOver(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	_ = r.n.Stop(context.Background())
	_ = r.n.Stop(context.Background())
	if s := r.n.State(); !s.HandedOver || s.Role != Standby {
		t.Errorf("%v", s)
	}
}

func TestAStopDuringAFenceTakesNothing(t *testing.T) {
	r := newRig(t, 1)
	ctx, cancel := context.WithCancel(context.Background())
	r.n.Fence = func(context.Context) error { cancel(); return nil }
	r.peers.p = seenStandby()
	_ = r.step(time.Second)
	r.peers.p = Peer{}
	r.now = r.now.Add(4 * time.Second)
	if err := r.n.Step(ctx); err == nil {
		t.Error("no error")
	}
	for _, e := range r.log {
		if e == "take" {
			t.Error("took the addresses on a cancelled step")
		}
	}
	if s := r.n.State(); s.Role != Standby {
		t.Errorf("%v", s)
	}
}

func TestPeerTookOverIsTrueOnlyForAnActivePeerOfAHigherTerm(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	_ = r.n.Stop(context.Background()) // handed over at term 1
	for name, c := range map[string]struct {
		p    Peer
		want bool
	}{
		"silent":         {Peer{}, false},
		"standby":        {seenStandby(), false},
		"active term 1":  {Peer{OnLink: true, Role: Active, Term: 1}, false},
		"active term 2":  {Peer{OnLink: true, Role: Active, Term: 2}, true},
		"promoting":      {Peer{OnLink: true, Role: Promoting, Term: 2}, false},
		"second path":    {Peer{OnSecond: true, Role: Active, Term: 3}, true},
		"not heard, old": {Peer{Role: Active, Term: 3}, false},
	} {
		r.peers.p = c.p
		if got := r.n.PeerTookOver(); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestHandedOverStaysWhenAStandbyPeerSaysAHigherTerm(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.gw = false
	_ = r.step(10 * time.Second) // handed over
	p := seenStandby()
	p.Term = 5
	r.peers.p = p
	_ = r.step(time.Second)
	if !r.n.State().HandedOver {
		t.Error("a standby peer ended the hand-over")
	}
}

// stateAlarms records the state the node publishes at the moment each sync is made (what the status file reads).
type stateAlarms struct {
	fakeAlarms
	state func() State
	seen  []State
}

func (s *stateAlarms) Sync(m []string, c []alarm.Condition) error {
	s.seen = append(s.seen, s.state())
	return s.fakeAlarms.Sync(m, c)
}

func TestTheStatusIsWrittenWithTheStateOfThisStepNotTheLast(t *testing.T) {
	r := newRig(t, 1)
	sa := &stateAlarms{}
	sa.state = r.n.State
	r.n.Alarms = sa
	r.peers.p = seenStandby()
	r.settle() // the step that takes the addresses
	if len(sa.seen) == 0 || sa.seen[len(sa.seen)-1].Role != Active || sa.seen[len(sa.seen)-1].Term != 1 {
		t.Fatalf("the status was written with %+v", sa.seen)
	}
}

func TestStopWritesTheStatusWithTheRoleItEndsWith(t *testing.T) {
	r := newRig(t, 1)
	sa := &stateAlarms{}
	sa.state = r.n.State
	r.n.Alarms = sa
	r.peers.p = seenStandby()
	r.settle()
	before := len(sa.seen)
	if err := r.n.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sa.seen) != before+1 || sa.seen[before].Role != Standby || !sa.seen[before].HandedOver {
		t.Fatalf("the status was not written at stop: %+v", sa.seen[before:])
	}
}

func TestAServiceThatEndsLeavesAStatusThatSaysUnknown(t *testing.T) {
	p := newLoopPair(t, true)
	path := filepath.Join(t.TempDir(), "status.json")
	sf := &StatusFile{Path: path}
	sf.State = p.svc[0].Node.State
	p.svc[0].Node.Alarms = sf
	p.start(t, 0)
	within(t, "a status with a role", func() bool {
		ns, _, err := ReadNode(path, time.Now(), os.Geteuid())
		return err == nil && ns.Role != "unknown"
	})
	p.cancel[0]()
	for range p.done[0] {
	}
	ns, _, err := ReadNode(path, time.Now(), os.Geteuid())
	if err != nil || ns.Role != "unknown" {
		t.Fatalf("after the end: %v %+v", err, ns)
	}
}

// A standby that was cut off (no gateway, and so no heartbeat from the peer either) hears nothing: its silence is its own, not the peer's. When the gateway
// answers again before the first heartbeat is back, it must wait the dead time to hear the peer before it takes the silence for a dead peer, or a healed
// network makes the standby take the role from an active node that never failed (seen in the lab, 2026-12-06: the roles swapped after a common outage).
func TestAStandbyWhoseGatewayCameBackWaitsToHearThePeerBeforeItTakesTheSilenceForDeath(t *testing.T) {
	r := newRig(t, 1)
	r.n.Dead = 3 * time.Second
	r.n.Policy = PromoteOnFenceFailure
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 1, Gateway: true, GatewayKnown: true, Ready: true, Fresh: true}
	_ = r.step(time.Second) // the active peer is heard
	r.gw = false
	r.peers.p = Peer{} // the node is cut off: silence and no gateway
	r.settle()
	if r.n.State().Role != Standby {
		t.Fatalf("a standby with no gateway took over: %v", r.n.State())
	}
	r.gw = true // the gateway answers; the peer's heartbeat is not here yet
	_ = r.step(time.Second)
	_ = r.step(time.Second)
	if r.n.State().Role != Standby || r.al.has("ha.failover") {
		t.Fatalf("the standby took over within the dead time of its gateway coming back: %v %v", r.n.State(), r.log)
	}
	_ = r.step(2 * time.Second) // more than the dead time since the gateway came back, the peer still silent: now it is a dead peer
	if r.n.State().Role != Active {
		t.Fatalf("a peer that stays silent after the dead time with the gateway reachable is not taken over: %v", r.n.State())
	}
}

func TestAStandbyThatNeverLostItsGatewayTakesOverAtOnce(t *testing.T) {
	r := silentRig(t, nil, PromoteOnFenceFailure)
	if r.n.State().Role != Active {
		t.Fatalf("%v", r.n.State())
	}
}

// The wait is for a silence the gateway outage can explain. A peer that was silent before the gateway was lost is not explained by it, and a gateway that
// flaps must not hold a takeover for ever: the wait is once for each loss of the peer.
func TestAPeerThatWasSilentBeforeTheGatewayWentIsNotWaitedFor(t *testing.T) {
	r := newRig(t, 1)
	r.n.Dead = 3 * time.Second
	r.n.Policy = PromoteOnFenceFailure
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 1, Gateway: true, GatewayKnown: true, Ready: true, Fresh: true}
	_ = r.step(time.Second)
	r.peers.p = Peer{}
	_ = r.step(500 * time.Millisecond) // the silence is seen (the node is not settled yet: nothing is done)
	r.gw = false
	_ = r.step(500 * time.Millisecond)
	r.gw = true
	_ = r.step(500 * time.Millisecond)
	_ = r.step(2 * time.Second) // settled, and the gateway came back less than the dead time ago, but the peer was already silent: not explained by the gateway
	if r.n.State().Role != Active {
		t.Fatalf("a peer that was silent before the gateway went was waited for: %v", r.n.State())
	}
}

func TestAFlappingGatewayHoldsATakeoverForOneDeadTimeOnly(t *testing.T) {
	r := newRig(t, 1)
	r.n.Dead = 3 * time.Second
	r.n.Policy = PromoteOnFenceFailure
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 1, Gateway: true, GatewayKnown: true, Ready: true, Fresh: true}
	_ = r.step(time.Second)
	r.gw = false
	r.peers.p = Peer{}
	r.settle() // cut off: silence and no gateway
	r.gw = true
	_ = r.step(time.Second) // back: the hold starts (until 3 s from now)
	r.gw = false
	_ = r.step(500 * time.Millisecond)
	r.gw = true
	_ = r.step(500 * time.Millisecond) // a flap: no new hold
	if r.n.State().Role != Standby {
		t.Fatalf("held no longer: %v", r.n.State())
	}
	_ = r.step(2500 * time.Millisecond) // 3.5 s after the first return: the first hold is over
	if r.n.State().Role != Active {
		t.Fatalf("a flapping gateway kept holding a takeover: %v", r.n.State())
	}
}

func TestAConfirmedFenceIsNotHeldBackByTheGatewayComingBack(t *testing.T) {
	in := sb(gone, FenceDone, HoldOnFenceFailure)
	in.GatewayRecent = true
	if got := Decide(in); got != Promote {
		t.Fatalf("a peer that is powered off was waited for: %v", got)
	}
}

// The gateway comes back in the very step in which the peer's silence is first seen (an outage that ends about the dead time after it began): the wait applies.
func TestAGatewayThatComesBackInTheStepOfTheFirstSilenceIsWaitedFor(t *testing.T) {
	r := newRig(t, 1)
	r.n.Policy = PromoteOnFenceFailure
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 1, Gateway: true, GatewayKnown: true, Ready: true, Fresh: true}
	_ = r.step(4 * time.Second) // settled, the peer heard
	r.gw = false
	_ = r.step(500 * time.Millisecond) // the gateway is lost, the peer's paths are still alive
	r.gw = true
	r.peers.p = Peer{} // the paths expire in the step in which the gateway is back
	_ = r.step(2 * time.Second)
	if r.n.State().Role != Standby {
		t.Fatalf("took over without waiting: %v", r.n.State())
	}
}

// A second common outage soon after the first healed is a new silence, and is waited for too.
func TestASecondOutageSoonAfterTheFirstIsWaitedForToo(t *testing.T) {
	r := newRig(t, 1)
	r.n.Policy = PromoteOnFenceFailure
	live := Peer{OnLink: true, OnSecond: true, Role: Active, Term: 1, Gateway: true, GatewayKnown: true, Ready: true, Fresh: true}
	r.peers.p = live
	_ = r.step(4 * time.Second)
	r.gw = false
	r.peers.p = Peer{}
	r.settle()
	r.gw = true
	_ = r.step(500 * time.Millisecond) // the first wait
	r.peers.p = live
	_ = r.step(time.Second) // the peer is heard again: healed
	_ = r.step(time.Second)
	r.gw = false
	r.peers.p = Peer{}
	_ = r.step(500 * time.Millisecond)
	r.settle()
	r.gw = true
	_ = r.step(500 * time.Millisecond)
	if r.n.State().Role != Standby {
		t.Fatalf("the second outage was not waited for: %v", r.n.State())
	}
}

// A peer whose database does not take what this node writes (the session database, written by the relay) is an alarm of its own while the peer is heard; a peer
// that is not heard is the alarm of the lost peer, which says more.
func TestAPeersDatabaseThatCannotBeWrittenIsAnAlarmWhileThePeerIsHeard(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	if r.al.has("ha.sessions.unwritable") {
		t.Fatalf("no probe yet: %v", r.al.conds)
	}
	r.n.SetSessionsWritable(false, "the database of the peer refused AUTH: -WRONGPASS")
	_ = r.step(time.Second)
	if !r.al.has("ha.sessions.unwritable") {
		t.Fatalf("not raised: %v", r.al.conds)
	}
	found := false
	for _, c := range r.al.conds {
		if c.ID == "ha.sessions.unwritable" && strings.Contains(c.Detail, "WRONGPASS") && strings.Contains(c.Detail, "node 1") {
			found = true
		}
	}
	if !found {
		t.Errorf("the reason is not in the alarm: %v", r.al.conds)
	}
	r.n.SetSessionsWritable(true, "")
	_ = r.step(time.Second)
	if r.al.has("ha.sessions.unwritable") {
		t.Errorf("stayed: %v", r.al.conds)
	}
	// the peer is gone: the database is not the news
	r.n.SetSessionsWritable(false, "x")
	r.peers.p = Peer{}
	r.settle()
	if r.al.has("ha.sessions.unwritable") || !r.al.has("ha.peer.lost") {
		t.Errorf("%v", r.al.conds)
	}
}

// A finding made while the peer was away is not news about the database of a peer that is back: the alarm waits for a probe made after.
func TestAFindingFromWhileThePeerWasAwayDoesNotRaiseTheAlarmWhenItReturns(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.peers.p = Peer{}
	r.settle()
	r.n.SetSessionsWritable(false, "the database of the peer cannot be reached")
	r.now = r.now.Add(time.Second)
	r.peers.p = seenStandby()
	_ = r.step(time.Second)
	if r.al.has("ha.sessions.unwritable") {
		t.Fatalf("raised on a finding from before: %v", r.al.conds)
	}
	r.now = r.now.Add(time.Second)
	r.n.SetSessionsWritable(false, "the database of the peer refused AUTH: -WRONGPASS")
	_ = r.step(time.Second)
	if !r.al.has("ha.sessions.unwritable") {
		t.Errorf("not raised by a probe made after: %v", r.al.conds)
	}
}

func TestASwitchoverAskedOfTheActiveNodeHandsOverToAReadyStandby(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	if err := r.n.RequestSwitchover(); err == nil {
		t.Fatal("a node that has just become active took a request: a retried request would send the role back and forth")
	}
	_ = r.step(switchCooldown + time.Second)
	if err := r.n.RequestSwitchover(); err != nil {
		t.Fatal(err)
	}
	r.peers.p = seenStandby()
	_ = r.step(6 * time.Second) // after the hold-down of a node that has just become active
	if st := r.n.State(); st.Role != Standby || !st.HandedOver {
		t.Fatalf("%+v", st)
	}
	if r.log[len(r.log)-1] != "release" {
		t.Errorf("%v", r.log)
	}
	// it is asked once: it does not hand over again, and does not take the role back by itself
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 2, Gateway: true, GatewayKnown: true, Ready: true, Fresh: true}
	_ = r.step(time.Second)
	if r.n.State().Role != Standby || r.n.State().HandedOver {
		t.Errorf("%+v", r.n.State())
	}
}

func TestASwitchoverIsRefusedWhenItCannotHappen(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	_ = r.step(switchCooldown + time.Second)
	r.peers.p = Peer{} // the peer is silent
	_ = r.step(time.Second)
	if err := r.n.RequestSwitchover(); err == nil {
		t.Error("asked with a silent peer")
	}
	r2 := newRig(t, 2)
	r2.peers.p = seenStandby()
	_ = r2.step(time.Second)
	if err := r2.n.RequestSwitchover(); err == nil {
		t.Error("a standby was asked")
	}
}

func TestASwitchoverThatTheStandbyDoesNotTakeUpIsWithdrawn(t *testing.T) {
	r := newRig(t, 1)
	p := seenStandby()
	r.peers.p = p
	r.settle()
	_ = r.step(switchCooldown + time.Second)
	if err := r.n.RequestSwitchover(); err != nil {
		t.Fatal(err)
	}
	// the standby stops being ready before the next step: nothing happens, and the request ends after its wait
	p.Ready = false
	r.peers.p = p
	_ = r.step(time.Second)
	if r.n.State().Role != Active {
		t.Fatalf("%+v", r.n.State())
	}
	_ = r.step(switchoverWait + time.Second)
	p.Ready = true
	r.peers.p = p
	_ = r.step(time.Second)
	if r.n.State().Role != Active {
		t.Errorf("a stale request handed over: %+v", r.n.State())
	}
}

func TestAnActiveNodeThatHandedOverTakesTheRoleBackWhenTheStandbyDoesNotTakeIt(t *testing.T) {
	r := newRig(t, 2) // the higher id: the lower-id rule does not bring it back
	p := seenStandby()
	p.HandedOver = true // the peer handed over: this node takes the role
	r.peers.p = p
	_ = r.step(10 * time.Second)
	if r.n.State().Role != Active {
		t.Fatalf("%+v", r.n.State())
	}
	_ = r.step(switchCooldown + time.Second)
	if err := r.n.RequestSwitchover(); err != nil {
		t.Fatal(err)
	}
	_ = r.step(time.Second)
	if st := r.n.State(); st.Role != Standby || !st.HandedOver {
		t.Fatalf("it did not hand over: %+v", st)
	}
	// the standby stays a standby (it cannot take the addresses): after the hold-down this node takes the role back
	r.peers.p = seenStandby()
	_ = r.step(6 * time.Second)
	if r.n.State().Role != Active {
		t.Errorf("the pair was left with no active node: %+v", r.n.State())
	}
	told := false // what is known, and nothing of the gateway: the peer says that it has one
	for _, c := range r.al.conds {
		if c.ID == "ha.failover" {
			told = strings.HasSuffix(c.Detail, "this node takes the role back: the peer did not take it") && !strings.Contains(c.Detail, "gateway")
		}
	}
	if !told {
		t.Errorf("the failover alarm: %v", r.al.conds)
	}
}

func TestAQuiescedStandbyDoesNotTakeOverAndSaysSo(t *testing.T) {
	r := newRig(t, 1)
	quiesced := true
	r.n.Quiesced = func() bool { return quiesced }
	r.n.Fence = func(context.Context) error { t.Error("a quiesced standby fenced its peer"); return nil }
	r.peers.p = Peer{} // the peer is silent
	_ = r.step(10 * time.Second)
	_ = r.step(10 * time.Second)
	if r.n.State().Role != Standby || !r.al.has("ha.standby.quiesced") {
		t.Fatalf("%+v %v", r.n.State(), r.al.conds)
	}
	for _, c := range r.al.conds {
		if c.ID == "ha.standby.quiesced" && !strings.Contains(c.Detail, "no failover") {
			t.Errorf("%q", c.Detail)
		}
	}
	// resumed: the alarm clears and the node acts as any standby does
	quiesced = false
	r.n.Fence = func(context.Context) error { return nil }
	_ = r.step(10 * time.Second)
	_ = r.step(10 * time.Second)
	if r.al.has("ha.standby.quiesced") {
		t.Errorf("%v", r.al.conds)
	}
}

// A node that took the role, handed it over and was then quiesced (still inside the ten minutes of its ha.failover notice) never takes over again: the
// notice does not unlock anything.
func TestAStandbyQuiescedRightAfterAHandoverNeverTakesOver(t *testing.T) {
	r := newRig(t, 2)
	p := seenStandby()
	p.HandedOver = true
	r.peers.p = p
	_ = r.step(10 * time.Second)
	if r.n.State().Role != Active || !r.al.has("ha.failover") {
		t.Fatalf("%+v %v", r.n.State(), r.al.conds)
	}
	_ = r.step(switchCooldown + time.Second)
	if err := r.n.RequestSwitchover(); err != nil {
		t.Fatal(err)
	}
	_ = r.step(time.Second)
	if r.n.State().Role != Standby {
		t.Fatalf("%+v", r.n.State())
	}
	r.n.Quiesced = func() bool { return true }
	r.n.Fence = func(context.Context) error { t.Error("a quiesced standby fenced its peer"); return nil }
	r.peers.p = Peer{} // the new active node goes silent
	for range 6 {
		_ = r.step(10 * time.Second)
	}
	if r.n.State().Role != Standby || !r.al.has("ha.standby.quiesced") {
		t.Errorf("%+v %v", r.n.State(), r.al.conds)
	}
}

// A quiesced standby says it is not ready, so that a switchover is never handed to a node that would not take it.
func TestAQuiescedStandbyIsNotReadyToTakeOver(t *testing.T) {
	r := newRig(t, 1)
	r.n.Quiesced = func() bool { return true }
	r.peers.p = seenStandby()
	_ = r.step(10 * time.Second)
	if r.n.State().Ready {
		t.Errorf("%+v", r.n.State())
	}
	r.n.Quiesced = func() bool { return false }
	_ = r.step(time.Second)
	if !r.n.State().Ready {
		t.Errorf("%+v", r.n.State())
	}
}

// A node that is quiesced and active (the standby took the role between the check and the record) stays ready to hand over, and says it refuses calls.
func TestAnActiveNodeThatIsQuiescedCanStillSwitchOverAndSaysSo(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	r.n.Quiesced = func() bool { return true }
	_ = r.step(switchCooldown + time.Second)
	if st := r.n.State(); st.Role != Active || !st.Ready {
		t.Fatalf("%+v", st)
	}
	if !r.al.has("ha.active.quiesced") || r.al.has("ha.standby.quiesced") {
		t.Errorf("%v", r.al.conds)
	}
	if err := r.n.RequestSwitchover(); err != nil {
		t.Errorf("a quiesced active node could not hand over: %v", err)
	}
}

// A quiesced standby tells its peer it will not take the role: a peer that restarted (and is a standby with the higher id) then takes it, instead of both waiting.
func TestAQuiescedStandbyTellsItsPeerItWillNotTakeTheRole(t *testing.T) {
	r := newRig(t, 1)
	r.n.Quiesced = func() bool { return true }
	r.peers.p = seenStandby()
	_ = r.step(10 * time.Second)
	if st := r.n.State(); st.Role != Standby || !st.HandedOver {
		t.Errorf("%+v", st)
	}
	r.n.Quiesced = func() bool { return false }
	_ = r.step(time.Second)
	if r.n.State().HandedOver {
		t.Errorf("a standby that is resumed went on saying it defers: %+v", r.n.State())
	}
	// the other node, the higher id, sees it and takes the role
	r2 := newRig(t, 2)
	p := seenStandby()
	p.HandedOver = true
	r2.peers.p = p
	_ = r2.step(10 * time.Second)
	if r2.n.State().Role != Active {
		t.Errorf("%+v", r2.n.State())
	}
}

// The status file says "promoting" before the fence starts: the helper believes it for a quiesce, and a fence can take most of a minute.
func TestTheStatusIsWrittenBeforeAFenceStarts(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = Peer{}
	before := -1
	r.n.Fence = func(context.Context) error { before = r.al.syncs; return nil }
	synced := r.al.syncs
	_ = r.step(10 * time.Second)
	_ = r.step(10 * time.Second)
	if before < 0 {
		t.Skip("no fence ran in this rig")
	}
	if before <= synced {
		t.Errorf("no status was written before the fence: %d %d", before, synced)
	}
}

func TestAPeersSwitchoverRequestIsHonouredByTheActiveNodeWithTheSamePreconditions(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	if err := r.n.RequestSwitchoverFromPeer(); err == nil {
		t.Fatal("a node that has just become active took the request of its peer")
	}
	_ = r.step(switchCooldown + time.Second)
	not := seenStandby()
	not.Ready = false
	r.peers.p = not
	if err := r.n.RequestSwitchoverFromPeer(); err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("a standby that is not ready: %v", err)
	}
	r.now = r.now.Add(switchPeerEvery)
	r.peers.p = seenStandby()
	if err := r.n.RequestSwitchoverFromPeer(); err != nil {
		t.Fatal(err)
	}
	_ = r.step(6 * time.Second)
	if st := r.n.State(); st.Role != Standby || !st.HandedOver {
		t.Fatalf("%+v", st)
	}
}

func TestAPeersSwitchoverRequestIsRefusedByAStandbyAndByAPeerThatClaimsTheRole(t *testing.T) {
	r2 := newRig(t, 2)
	r2.peers.p = seenStandby()
	_ = r2.step(time.Second)
	if err := r2.n.RequestSwitchoverFromPeer(); err == nil || !strings.Contains(err.Error(), "not the active") {
		t.Errorf("standby asked by a standby: %v", err)
	}
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	_ = r.step(switchCooldown + time.Second)
	both := seenStandby()
	both.Role = Active
	r.peers.p = both
	if err := r.n.RequestSwitchoverFromPeer(); err == nil || !strings.Contains(err.Error(), "not a standby") {
		t.Errorf("a peer that says it is active: %v", err)
	}
}

func TestPeerSwitchoverRequestsAreRateLimited(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	_ = r.step(switchCooldown + time.Second)
	r.peers.p = Peer{} // refused for another reason, still counted
	if err := r.n.RequestSwitchoverFromPeer(); err == nil {
		t.Fatal("silent peer")
	}
	r.peers.p = seenStandby()
	if err := r.n.RequestSwitchoverFromPeer(); err == nil || !strings.Contains(err.Error(), "a moment ago") {
		t.Fatalf("a second request at once: %v", err)
	}
	r.now = r.now.Add(switchPeerEvery)
	if err := r.n.RequestSwitchoverFromPeer(); err != nil {
		t.Fatal(err)
	}
}

// flakyVIP fails its first releases.
type flakyVIP struct {
	*fakeVIP
	fails int
}

func (f *flakyVIP) Release(ctx context.Context) error {
	if f.fails > 0 {
		f.fails--
		return errors.New("ip: signal: terminated")
	}
	return f.fakeVIP.Release(ctx)
}

// An active node that ends with its addresses on goes silent, and its peer powers it off: one failed command is not a reason for that.
func TestAStopTriesTheReleaseAgain(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	if r.n.State().Role != Active {
		t.Fatal("not active")
	}
	r.n.VIP = &flakyVIP{r.vip, 2}
	var logged []string
	r.n.Logf = func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	if err := r.n.Stop(context.Background()); err != nil || r.vip.held {
		t.Fatalf("%v, held %v", err, r.vip.held)
	}
	if len(logged) != 2 || !strings.Contains(logged[0], "signal: terminated") {
		t.Errorf("what failed is not in the log: %q", logged)
	}
	if s := r.n.State(); s.Role != Standby || !s.HandedOver {
		t.Fatalf("%+v", s)
	}
}

func TestAStopDoesNotTryTheReleaseBeyondItsTime(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	f := &flakyVIP{r.vip, 1000}
	r.n.VIP = f
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := r.n.Stop(ctx); err == nil || f.fails != 999 {
		t.Fatalf("%v, %d left", err, f.fails)
	}
}

func TestTheAlarmsOfTheMediaSessionsComeAndGo(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.peers.p.Role, r.peers.p.Term = Active, 3 // this node is the standby
	r.settle()
	r.n.SetMediaOwned(false, "refused")
	r.n.SetSessionsMissing(true, 3, 0)
	_ = r.step(time.Second)
	if !r.al.has("ha.media.owner") || !r.al.has("ha.sessions.missing") || r.al.has("ha.sessions.missing.emergency") {
		t.Errorf("%v", r.al.conds)
	}
	r.n.SetSessionsMissing(true, 3, 1)
	_ = r.step(time.Second)
	if r.al.has("ha.sessions.missing") || !r.al.has("ha.sessions.missing.emergency") {
		t.Errorf("%v", r.al.conds)
	}
	r.n.SetMediaOwned(true, "")
	r.n.SetSessionsMissing(true, 0, 0)
	_ = r.step(time.Second)
	if r.al.has("ha.media.owner") || r.al.has("ha.sessions.missing.emergency") {
		t.Errorf("%v", r.al.conds)
	}
}

// The active node says what its standby reported, with the standby's number.
func TestTheActiveNodeRaisesTheAlarmOfItsStandbysMissingCalls(t *testing.T) {
	r := activeRig(t)
	r.n.SetPeerMedia(true, 2, 0)
	_ = r.step(time.Second)
	if !r.al.has("ha.sessions.missing") {
		t.Fatalf("%v", r.al.conds)
	}
	for _, c := range r.al.conds {
		if c.ID == "ha.sessions.missing" && !strings.Contains(c.Detail, "takeover by node 2") {
			t.Errorf("%s", c.Detail)
		}
	}
	r.n.SetPeerMedia(true, 0, 0)
	if _ = r.step(time.Second); r.al.has("ha.sessions.missing") {
		t.Errorf("%v", r.al.conds)
	}
}

func TestSessionsThatStayInDoubtOnTheStandbyAreAnAlarm(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.peers.p.Role, r.peers.p.Term = Active, 3
	r.settle()
	r.n.SetSessionsKept(2)
	_ = r.step(time.Second)
	if !r.al.has("ha.sessions.unproven") {
		t.Errorf("%v", r.al.conds)
	}
	r.n.SetSessionsKept(0)
	if _ = r.step(time.Second); r.al.has("ha.sessions.unproven") {
		t.Errorf("%v", r.al.conds)
	}
}
