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
	tries int
	ok    bool
	logs  []string
}

func newRetryRig(t *testing.T, id int, policy FencePolicy) *retryRig {
	t.Helper()
	r := &retryRig{rig: newRig(t, id)}
	r.n.Policy = policy
	r.n.Logf = func(f string, a ...any) { r.logs = append(r.logs, strings.TrimSpace(f)) }
	r.n.Fence = func(context.Context) error {
		r.tries++
		if r.ok {
			return nil
		}
		return errors.New("the controller does not answer")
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
