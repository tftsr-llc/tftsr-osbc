// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

func TestNoCommitIsLetInUntilTheRoleHasMovedForNewSettings(t *testing.T) {
	held := false
	while := func(_ config.Config, f func()) bool { held = true; f(); held = false; return true }
	moved := time.Now().Add(300 * time.Millisecond)
	role := func() (string, error) {
		if !held {
			t.Error("not held")
		}
		if time.Now().After(moved) {
			return "standby", nil
		}
		return "active", nil
	}
	tell := settingsTeller(while, role, func(context.Context, string) (bool, error) { return false, nil })
	start := time.Now()
	if done, err := tell(context.Background(), config.Config{}, "x"); done || err != nil || time.Now().Before(moved) || time.Since(start) > 5*time.Second {
		t.Errorf("%v %v after %s", done, err, time.Since(start))
	}
	// a refusal and "it runs on them" are answers: nothing is waited for
	for _, a := range []struct {
		done bool
		err  error
	}{{true, nil}, {false, &ha.SyncRefused{Reason: "the standby is not ready"}}} {
		tell := settingsTeller(while, func() (string, error) { t.Error("waited"); return "standby", nil }, func(context.Context, string) (bool, error) { return a.done, a.err })
		if done, err := tell(context.Background(), config.Config{}, "x"); done != a.done || !errors.Is(err, a.err) {
			t.Errorf("%v %v", done, err)
		}
	}
	tell = settingsTeller(func(config.Config, func()) bool { return false }, role, func(context.Context, string) (bool, error) { t.Error("asked"); return true, nil })
	if done, err := tell(context.Background(), config.Config{}, "x"); done || err == nil {
		t.Errorf("%v %v", done, err)
	}
}

func TestTheHoldEndsOnlyWhenTheNodeIsTheStandbyAndNotForACallThatWasNeverMade(t *testing.T) {
	while := func(_ config.Config, f func()) bool { f(); return true }
	n := 0
	role := func() (string, error) { // the service ends and starts again: for a moment nobody knows the role
		if n++; n < 4 {
			return "unknown", nil
		}
		return "standby", nil
	}
	tell := settingsTeller(while, role, func(context.Context, string) (bool, error) { return false, ha.ErrOutcomeUnknown })
	if _, err := tell(context.Background(), config.Config{}, "x"); !errors.Is(err, ha.ErrOutcomeUnknown) || n != 4 {
		t.Errorf("%v after %d", err, n)
	}
	n = 0
	tell = settingsTeller(while, role, func(context.Context, string) (bool, error) { return false, errors.New("no such socket") })
	if _, err := tell(context.Background(), config.Config{}, "x"); err == nil || n != 0 {
		t.Errorf("%v, waited %d", err, n)
	}
}

// The HA service of a node that has just handed over starts again, and its role is unknown for some seconds: it is still the standby, or a commit made then is lost.
func TestAStandbyWhoseRoleIsNotKnownForAMomentIsStillTheStandby(t *testing.T) {
	now := time.Unix(1000, 0)
	r, rerr := "standby", error(nil)
	role, gate := rememberStandby(func() (string, error) { return r, rerr }, func() time.Time { return now })
	if !gate() {
		t.Fatal("standby")
	}
	r = "unknown"
	now = now.Add(5 * time.Second)
	if !gate() {
		t.Error("forgotten at once")
	}
	r, rerr = "", errors.New("no file")
	if !gate() {
		t.Error("forgotten at once with no file")
	}
	if got, err := role(); got != "" || err == nil {
		t.Errorf("the role itself is not made up: %q %v", got, err)
	}
	now = now.Add(roleMemory)
	if gate() {
		t.Error("never forgotten: a node whose HA service is gone could not be configured")
	}
	r, rerr = "active", nil
	_ = gate()
	r = "unknown"
	if gate() {
		t.Error("an active node is not the standby")
	}
}

func TestAChangeOfAPathWaitsForTheLastOneButNeverForAServiceThatDoesNotAnswer(t *testing.T) {
	run, to := config.Config{Listen: config.Listen{Address: "run"}}, config.Config{Listen: config.Listen{Address: "to"}}
	for name, x := range map[string]struct {
		on  string // which one the service runs on
		err error
		ok  bool
	}{
		"it runs on the last one":                      {"run", nil, true},
		"back to the addresses it runs on":             {"to", nil, true},
		"it runs on others":                            {"", nil, false},
		"it does not answer: a wrong address stops it": {"", errors.New("no socket"), true},
	} {
		err := pathsReady(func(c config.Config) (bool, error) { return c.Listen.Address == x.on, x.err }, run, to)
		if (err == nil) != x.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
