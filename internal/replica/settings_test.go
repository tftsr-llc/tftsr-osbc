// SPDX-License-Identifier: AGPL-3.0-only

package replica

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

type settingsCalls struct {
	sums []string
	done bool
	err  error
}

func settingsSender(t *testing.T) (*rig, *settingsCalls, *bool) {
	t.Helper()
	r, c, settled := newRig(t), &settingsCalls{}, true
	r.s.Settings = func(_ context.Context, _ config.Config, sum string) (bool, error) {
		c.sums = append(c.sums, sum)
		return c.done, c.err
	}
	r.s.Settled = func() bool { return settled }
	return r, c, &settled
}

func sumOf(t *testing.T, c config.Config) string {
	t.Helper()
	rt, err := ha.RuntimeFrom(c)
	if err != nil {
		t.Fatal(err)
	}
	s, err := rt.Sum()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (r *rig) after(d time.Duration) { r.now = r.now.Add(d); r.step() }

func TestTheNodeIsToldOfItsSettingsOnlyAfterTheStandbyHoldsTheConfiguration(t *testing.T) {
	r, c, _ := settingsSender(t)
	r.answer = func(string) ([]byte, error) { return nil, errors.New("no answer") }
	for i := 0; i < 60; i++ {
		r.after(Tick)
	}
	if len(c.sums) != 0 {
		t.Fatal("told although the standby has nothing")
	}
	r.answer = func(string) ([]byte, error) { return []byte(`{"status":"ok"}`), nil }
	r.after(retryMax)
	if len(c.sums) != 0 {
		t.Fatal("told in the step of the apply: the standby has not started again on its own new settings")
	}
	r.after(settingsAfter)
	if len(c.sums) != 1 || c.sums[0] != sumOf(t, *r.cfg) {
		t.Fatalf("%v", c.sums)
	}
}

func TestTheNodeIsToldAgainUntilNothingWaitsAndThenForTheNextChange(t *testing.T) {
	r, c, _ := settingsSender(t)
	c.err = errors.New("the standby says it is not ready to take over")
	r.step()
	r.after(settingsAfter)
	r.after(Tick)
	if len(c.sums) != 1 {
		t.Fatalf("asked again at once: %d", len(c.sums))
	}
	c.err = nil // asked: the hand-over may still not happen
	r.after(settingsRetry)
	c.done = true
	r.after(settingsRetry)
	if len(c.sums) != 3 {
		t.Fatalf("%d", len(c.sums))
	}
	for i := 0; i < 5; i++ {
		r.after(settingsRetry)
	}
	if len(c.sums) != 3 {
		t.Fatalf("asked %d times after nothing waited", len(c.sums))
	}
	// a change of the node's own part alone is not sent to the standby, and still has to be taken
	n := *r.cfg
	h := *n.HA
	h.Second.Peer = "10.0.0.7"
	n.HA = &h
	r.cfg = &n
	r.after(Tick)
	if len(c.sums) != 4 || c.sums[3] != sumOf(t, n) {
		t.Fatalf("%v", c.sums)
	}
}

func TestTheNodeIsNotToldWhileAChangeIsBeingMade(t *testing.T) {
	r, c, settled := settingsSender(t)
	r.step()
	*settled = false
	for i := 0; i < 10; i++ {
		r.after(settingsAfter)
	}
	if len(c.sums) != 0 {
		t.Fatal("told while a commit is applied or waits for its confirmation")
	}
	*settled = true
	r.after(Tick)
	if len(c.sums) != 1 {
		t.Fatal("not told")
	}
}

func TestAStandbyTellsItsNodeNothing(t *testing.T) {
	r, c, _ := settingsSender(t)
	r.role = "standby"
	for i := 0; i < 10; i++ {
		r.after(settingsAfter)
	}
	if len(c.sums) != 0 {
		t.Fatal("told")
	}
}

// What was done is forgotten with the role: the node that is active again asks again.
func TestTheNodeIsToldAgainAfterItWasNotActive(t *testing.T) {
	r, c, _ := settingsSender(t)
	c.done = true
	r.step()
	r.after(settingsAfter)
	r.role = "standby"
	r.after(Tick)
	r.role = "active"
	r.after(Tick)
	r.after(settingsAfter)
	if len(c.sums) != 2 {
		t.Fatalf("%d", len(c.sums))
	}
}

// What an operator has not confirmed goes back by itself: the standby is not given it, and the alarm says that it does not have what runs.
func TestAConfigurationThatIsNotConfirmedIsNotOffered(t *testing.T) {
	r, _, settled := settingsSender(t)
	r.step()
	n := len(r.calls)
	c := pairConfig(5070)
	r.cfg = &c
	*settled = false
	for i := 0; i < 20; i++ {
		r.after(Tick)
	}
	if len(r.calls) != n {
		t.Fatalf("offered: %s", r.ops())
	}
	if conds := r.s.Conditions(); len(conds) != 1 || conds[0].ID != BehindID {
		t.Fatalf("%v", conds)
	}
	*settled = true
	r.after(Tick)
	if len(r.calls) != n+2 || len(r.s.Conditions()) != 0 {
		t.Fatalf("%s %v", r.ops(), r.s.Conditions())
	}
}

// An apply on the standby takes seconds: the time for it to start again begins when it has answered.
func TestTheWaitForTheStandbyBeginsWhenItHasAnswered(t *testing.T) {
	r, c, _ := settingsSender(t)
	r.answer = func(op string) ([]byte, error) {
		if op == "apply" {
			r.now = r.now.Add(30 * time.Second)
		}
		return []byte(`{"status":"ok"}`), nil
	}
	r.step()
	r.after(time.Second)
	if len(c.sums) != 0 {
		t.Fatal("told at once after a slow apply")
	}
	r.after(settingsAfter)
	if len(c.sums) != 1 {
		t.Fatal("not told")
	}
}

func TestWhatWasDoneIsForgottenWhenTheSettingsChangeOrTheServiceStartsAgain(t *testing.T) {
	r, c, _ := settingsSender(t)
	c.done = true
	x := *r.cfg
	r.step()
	r.after(settingsAfter)
	// other settings while the standby cannot be reached, and then the first ones again
	r.answer = func(string) ([]byte, error) { return nil, errors.New("no answer") }
	y := pairConfig(5060)
	y.HA.OnFenceFailure = "promote"
	r.cfg = &y
	r.after(Tick)
	r.answer = func(string) ([]byte, error) { return []byte(`{"status":"ok"}`), nil }
	r.cfg = &x
	r.after(retryMax)
	r.after(settingsAfter)
	if len(c.sums) != 2 {
		t.Fatalf("told %d times", len(c.sums))
	}
	r.role = "unknown"
	r.after(Tick)
	r.role = "active"
	r.after(Tick)
	if len(c.sums) != 3 {
		t.Fatalf("not told after the service started again: %d", len(c.sums))
	}
}

// The addresses of the link changed on both nodes: this node's service still uses the old ones, so the standby, which took the configuration, cannot be reached.
func TestTheNodeIsToldWhenAStandbyThatHoldsTheConfigurationCannotBeReached(t *testing.T) {
	r, c, _ := settingsSender(t)
	c.done = true
	r.step()
	r.after(settingsAfter)
	r.answer = func(string) ([]byte, error) { return nil, errors.New("no answer") }
	r.after(ReofferEvery)
	n := *r.cfg
	h := *n.HA
	h.Second.Peer = "10.0.0.7"
	n.HA = &h
	r.cfg = &n
	r.after(retryMax)
	if len(c.sums) != 2 {
		t.Fatalf("told %d times", len(c.sums))
	}
}

// An apply whose answer was lost may have been made: what the standby holds is not known, and a rollback to what it held before is offered again.
func TestAnApplyWithNoAnswerForgetsWhatTheStandbyHeld(t *testing.T) {
	r, c, _ := settingsSender(t)
	d1 := *r.cfg
	r.step()
	r.after(settingsAfter)
	told := len(c.sums)
	r.answer = func(op string) ([]byte, error) {
		if op == "apply" {
			return nil, errors.New("no answer")
		}
		return []byte(`{"status":"ok"}`), nil
	}
	d2 := pairConfig(5070)
	r.cfg = &d2
	r.after(settingsRetry)
	r.answer = func(string) ([]byte, error) { return []byte(`{"status":"ok"}`), nil }
	r.cfg = &d1
	n := len(r.calls)
	r.after(retryMax)
	if len(r.calls) != n+2 || len(c.sums) != told {
		t.Fatalf("%s, told %d then %d", r.ops(), told, len(c.sums))
	}
}
