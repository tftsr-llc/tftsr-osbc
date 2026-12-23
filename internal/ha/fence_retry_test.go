// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// retryRig is a standby whose peer went silent and whose first fence failed; tries counts the fences, and the fence works once ok is set.
type retryRig struct {
	*rig
	tries int // fences
	offs  int // power offs
	ok    bool
	logs  []string

	listened []time.Duration // the waits before a power off
}

func newRetryRig(t *testing.T, id int, policy FencePolicy) *retryRig {
	t.Helper()
	r := &retryRig{rig: newRig(t, id)}
	r.n.Policy = policy
	r.n.Listen = func(_ context.Context, d time.Duration) { r.listened = append(r.listened, d); r.now = r.now.Add(d) }
	r.n.Logf = func(f string, a ...any) { r.logs = append(r.logs, strings.TrimSpace(f)) }
	r.n.Fence = func(ctx context.Context) error {
		r.tries++
		if !r.ok {
			return errors.New("the controller does not answer")
		}
		if err := beforePowerOff(ctx); err != nil { // as every fencer does, after the identity
			return err
		}
		r.offs++
		return nil
	}
	p := seenStandby()
	p.Role = Active // so that this node stays a standby while it hears it
	r.peers.p = p
	_ = r.step(time.Second)
	r.settle()
	r.peers.p = Peer{}
	_ = r.step(time.Second)
	if r.tries != 1 || r.n.State().Role == Active {
		t.Fatalf("the first fence: %d tries, %v", r.tries, r.n.State())
	}
	return r
}

func (r *retryRig) run(d time.Duration) {
	for range int(d / time.Second) {
		_ = r.step(time.Second)
	}
}

func TestAFailedFenceIsTriedAgainWhileThePeerIsSilent(t *testing.T) {
	r := newRetryRig(t, 1, HoldOnFenceFailure)
	r.run(29 * time.Second)
	if r.tries != 1 {
		t.Fatalf("tried again too soon: %d", r.tries)
	}
	r.run(2 * time.Second)
	if r.tries != 2 {
		t.Fatalf("not tried again: %d", r.tries)
	}
	r.run(5 * time.Minute)
	if r.tries < 10 || r.tries > 13 {
		t.Errorf("%d tries in five minutes", r.tries)
	}
	r.ok = true
	r.run(31 * time.Second)
	if r.n.State().Role != Active {
		t.Errorf("did not take over once the peer was confirmed off: %v", r.n.State())
	}
	if r.al.has("ha.fence.failed") || r.al.has("ha.fence.hold") {
		t.Error("the alarms stayed")
	}
	n := r.tries
	r.run(2 * time.Minute)
	if r.tries != n {
		t.Error("an active node fenced")
	}
}

// The two nodes wait for different times: two standbys that do not hear each other must not go on trying in the same second.
func TestTheHigherIDWaitsLongerBeforeItTriesAgain(t *testing.T) {
	r := newRetryRig(t, 2, HoldOnFenceFailure)
	r.run(38 * time.Second)
	if r.tries != 1 {
		t.Fatalf("%d tries", r.tries)
	}
	r.run(4 * time.Second)
	if r.tries != 2 {
		t.Fatalf("%d tries", r.tries)
	}
}

func TestAFailedFenceIsNotTriedAgainWhenItMustNot(t *testing.T) {
	for name, c := range map[string]struct {
		policy FencePolicy
		set    func(*retryRig)
	}{
		"no choice was made":   {FencePolicy(0), func(*retryRig) {}},
		"the peer is heard":    {HoldOnFenceFailure, func(r *retryRig) { p := seenStandby(); p.Role = Active; r.peers.p = p }},
		"no gateway":           {HoldOnFenceFailure, func(r *retryRig) { r.gw = false }},
		"the node is quiesced": {HoldOnFenceFailure, func(r *retryRig) { r.n.Quiesced = func() bool { return true } }},
	} {
		r := newRetryRig(t, 1, c.policy)
		c.set(r)
		r.run(3 * time.Minute)
		if r.tries != 1 {
			t.Errorf("%s: %d tries", name, r.tries)
		}
	}
}

// A peer that was heard for a moment is coming up: it gets the whole time again.
func TestAPeerHeardForAMomentIsNotFencedAtOnceAgain(t *testing.T) {
	r := newRetryRig(t, 1, HoldOnFenceFailure)
	r.run(27 * time.Second)
	p := seenStandby()
	p.Role = Active
	r.peers.p = p
	_ = r.step(time.Second)
	r.peers.p = Peer{}
	r.run(28 * time.Second)
	if r.tries != 1 {
		t.Fatalf("%d tries within the time of a peer that was just heard", r.tries)
	}
	r.run(4 * time.Second)
	if r.tries != 2 {
		t.Fatalf("%d tries", r.tries)
	}
}

func TestTheAlarmsStayWhileAFenceIsTriedAgain(t *testing.T) {
	r := newRetryRig(t, 1, HoldOnFenceFailure)
	failed, hold := false, false
	r.n.Fence = func(context.Context) error { // the alarms were synced just before this
		r.tries++
		failed, hold = r.al.has("ha.fence.failed"), r.al.has("ha.fence.hold")
		return errors.New("the controller does not answer")
	}
	r.run(31 * time.Second)
	if r.tries != 2 || !failed || !hold {
		t.Errorf("tries %d, during the second one: failed %v hold %v", r.tries, failed, hold)
	}
}

func TestTheSameCauseOfAFailedFenceIsLoggedOnce(t *testing.T) {
	r := newRetryRig(t, 1, HoldOnFenceFailure)
	r.run(5 * time.Minute)
	n := 0
	for _, l := range r.logs {
		if strings.Contains(l, "the fence of node") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d lines for one cause", n)
	}
}

// The network of this node failed, and with it the paths, the controller and then the gateway. When all of it comes back the peer is not dead: it has not been heard yet.
func TestAFenceIsNotTriedAgainAtOnceWhenTheGatewayComesBack(t *testing.T) {
	r := newRetryRig(t, 1, HoldOnFenceFailure)
	r.gw = false
	r.run(2 * time.Minute)
	r.gw, r.ok = true, true
	r.run(r.n.Dead)
	if r.tries != 1 {
		t.Fatalf("fenced %d times just after the gateway came back", r.tries)
	}
	r.run(3 * time.Second)
	if r.offs != 1 || len(r.listened) == 0 || r.n.State().Role != Active {
		t.Errorf("%d power offs, %v, listened %v: the peer stayed silent", r.offs, r.n.State(), r.listened)
	}
}

// A gateway that misses one probe now and then must not put the next try off for ever.
func TestAGatewayThatFlapsDoesNotStopTheTries(t *testing.T) {
	r := newRetryRig(t, 2, HoldOnFenceFailure)
	r.ok = true
	for range 10 {
		r.gw = false
		_ = r.step(time.Second)
		r.gw = true
		r.run(24 * time.Second)
	}
	if r.offs != 1 || r.n.State().Role != Active {
		t.Errorf("%d tries, %d power offs, %v", r.tries, r.offs, r.n.State())
	}
}

// "promote": the fence failed, but the peer was heard after it. The old failure says nothing of the silence that follows.
func TestAFailedFenceIsForgottenOnceThePeerIsHeardWithPromote(t *testing.T) {
	r := &retryRig{rig: newRig(t, 1)}
	r.n.Policy = PromoteOnFenceFailure
	r.n.Listen = func(_ context.Context, d time.Duration) { r.listened = append(r.listened, d); r.now = r.now.Add(d) }
	heard := seenStandby()
	heard.Role = Active
	r.n.Fence = func(ctx context.Context) error {
		r.tries++
		if r.tries == 1 {
			r.peers.p = heard
			return errors.New("the controller does not answer")
		}
		if err := beforePowerOff(ctx); err != nil {
			return err
		}
		r.offs++
		return nil
	}
	r.peers.p = heard
	_ = r.step(time.Second)
	r.settle()
	r.peers.p = Peer{}
	_ = r.step(time.Second)
	if r.tries != 1 || r.n.State().Role != Standby {
		t.Fatalf("%d tries, %v", r.tries, r.n.State())
	}
	r.peers.p = Peer{}
	r.run(8 * time.Second)
	if r.tries != 2 || r.offs != 1 || len(r.listened) == 0 || r.n.State().Role != Active {
		t.Errorf("%d tries, %d power offs, listened %v, %v", r.tries, r.offs, r.listened, r.n.State())
	}
}

// The controller answers again because the network is back: the peer is listened to before it is powered off.
func TestATryListensForThePeerBeforeThePowerOff(t *testing.T) {
	for id, want := range map[int]time.Duration{1: 3 * time.Second, 2: 6 * time.Second} {
		r := newRetryRig(t, id, HoldOnFenceFailure)
		if len(r.listened) != 0 {
			t.Fatalf("the first try waited: %v", r.listened)
		}
		r.ok = true
		r.n.Listen = func(_ context.Context, d time.Duration) {
			r.listened = append(r.listened, d)
			r.now = r.now.Add(d)
			if len(r.listened) == 2 { // the peer is heard while it listens
				p := seenStandby()
				p.Role = Active
				r.peers.p = p
			}
		}
		r.run(45 * time.Second)
		var sum time.Duration
		for _, d := range r.listened {
			sum += d
		}
		if r.offs != 0 || r.n.State().Role != Standby || sum == 0 || sum > want {
			t.Errorf("node %d: %d power offs of a peer that is heard, %v, listened %s", id, r.offs, r.n.State(), sum)
		}
		// silent again, for good
		r.peers.p, r.listened = Peer{}, nil
		r.n.Listen = func(_ context.Context, d time.Duration) { r.listened = append(r.listened, d); r.now = r.now.Add(d) }
		r.run(60 * time.Second)
		if r.offs != 1 || r.n.State().Role != Active {
			t.Errorf("node %d: %d power offs, %v", id, r.offs, r.n.State())
		}
	}
}

func TestTheFirstTryLooksForThePeerBeforeThePowerOffToo(t *testing.T) {
	off := false
	r := silentRig(t, func(r *rig) func(context.Context) error {
		return func(ctx context.Context) error {
			p := seenStandby() // heard while the identity was read
			p.Role = Active
			r.peers.p = p
			if err := beforePowerOff(ctx); err != nil {
				return err
			}
			off = true
			return nil
		}
	}, HoldOnFenceFailure)
	if off || r.n.State().Role != Standby {
		t.Errorf("powered off a peer that is heard (%v), %v", off, r.n.State())
	}
}

// Each method asks after it has read the identity and before it gives the order.
func TestEveryMethodAsksBeforeThePowerOff(t *testing.T) {
	no := errors.New("the peer is heard again")
	ctx := withPowerOffCheck(context.Background(), func(context.Context) error { return no })
	i := &fakeIPMI{status: []string{"Chassis Power is on"}}
	if err := newFencer(t, i).Fence(ctx); !errors.Is(err, no) {
		t.Errorf("ipmi: %v", err)
	}
	for _, c := range i.calls {
		if contains2(c, "off") {
			t.Error("ipmi: the order was given")
		}
	}
	rf := &fakeRedfish{states: []string{"On"}}
	f, _ := newRedfishFencer(t, rf)
	if err := f.Fence(ctx); !errors.Is(err, no) || len(rf.resets) != 0 || rf.gets != 1 {
		t.Errorf("redfish: %v, %d resets, %d reads", err, len(rf.resets), rf.gets)
	}
	pv := &fakePVE{states: []string{"running"}}
	p, _ := newPVEFencer(t, pv)
	if err := p.Fence(ctx); !errors.Is(err, no) {
		t.Errorf("proxmox: %v", err)
	}
	if pv.stops != 0 {
		t.Error("proxmox: the order was given")
	}
}

// With "promote" a node takes the role after a fence that failed. A fence that was ended because the peer is heard has not failed: a peer that is heard for a moment
// and goes silent again is fenced, and the role is not taken without that.
func TestAFenceEndedByThePeerIsNotAFailedOneWithPromote(t *testing.T) {
	r := &retryRig{rig: newRig(t, 1), ok: true}
	r.n.Policy = PromoteOnFenceFailure
	r.n.Listen = func(_ context.Context, d time.Duration) { r.listened = append(r.listened, d); r.now = r.now.Add(d) }
	heard := seenStandby()
	heard.Role = Active
	r.n.Fence = func(ctx context.Context) error {
		r.tries++
		if r.tries == 1 {
			r.peers.p = heard
		}
		if err := beforePowerOff(ctx); err != nil {
			return err
		}
		r.offs++
		return nil
	}
	r.peers.p = heard
	_ = r.step(time.Second)
	r.settle()
	r.peers.p = Peer{}
	_ = r.step(time.Second)
	if r.tries != 1 || r.offs != 0 || r.n.State().Role != Standby {
		t.Fatalf("%d tries, %d power offs, %v", r.tries, r.offs, r.n.State())
	}
	if r.al.has("ha.fence.failed") {
		t.Error("the alarm of a failed fence, and none failed")
	}
	r.peers.p = Peer{}
	r.run(10 * time.Second)
	if r.offs != 1 || r.tries != 2 || r.n.State().Role != Active {
		t.Errorf("%d tries, %d power offs, %v", r.tries, r.offs, r.n.State())
	}
	if len(r.listened) == 0 {
		t.Error("did not listen before the power off of a peer that was just heard")
	}
}

// The wait after the gateway comes back is made once for a silence. A gateway that goes and comes back again brings the peer back too: the first try listens.
func TestTheFirstTryListensAfterTheGatewayCameBack(t *testing.T) {
	r := &retryRig{rig: newRig(t, 1), ok: true}
	r.n.Policy = HoldOnFenceFailure
	r.n.Listen = func(_ context.Context, d time.Duration) { r.listened = append(r.listened, d); r.now = r.now.Add(d) }
	r.n.Fence = func(ctx context.Context) error {
		r.tries++
		if err := beforePowerOff(ctx); err != nil {
			return err
		}
		r.offs++
		return nil
	}
	heard := seenStandby()
	heard.Role = Active
	r.peers.p = heard
	_ = r.step(time.Second)
	r.settle()
	r.gw = false
	_ = r.step(time.Second)
	r.peers.p = Peer{}
	_ = r.step(time.Second)
	r.gw = true
	_ = r.step(time.Second)
	r.gw = false
	r.run(20 * time.Second)
	r.gw = true
	r.run(8 * time.Second)
	var sum time.Duration
	for _, d := range r.listened {
		sum += d
	}
	if r.offs != 1 || sum < r.n.Dead {
		t.Errorf("%d power offs after listening for %s", r.offs, sum)
	}
}
