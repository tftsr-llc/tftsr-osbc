// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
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
	// a node that fences its peer has not taken the role, for as long as a fence takes (its status says so once, and is believed for 20 s)
	r, rerr = "promoting", nil
	for range 20 {
		now = now.Add(time.Second)
		if !gate() {
			t.Fatal("a node that fences its peer is not taken for the standby")
		}
	}
	r = "unknown"
	now = now.Add(27 * time.Second)
	if !gate() {
		t.Error("forgotten while the fence still runs")
	}
	r, rerr = "active", nil
	_ = gate()
	r = "unknown"
	if gate() {
		t.Error("an active node is not the standby")
	}
}

func TestAChangeOfAPathIsAskedAgainWhileTheServiceStartsAndAllowedWhenItNeverAnswers(t *testing.T) {
	silent := &net.OpError{Op: "dial", Net: "unix", Err: os.NewSyscallError("connect", syscall.ENOENT)}
	refuses := &net.OpError{Op: "dial", Net: "unix", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	slow := fmt.Errorf("%w (i/o timeout)", ha.ErrOutcomeUnknown)
	ended, end := context.WithCancel(context.Background())
	end()
	for name, x := range map[string]struct {
		answers []error // nil: an answer
		may     bool
		asked   int
		ok      bool
		logged  bool
		ctx     context.Context
		fresh   bool
	}{
		"yes":                    {[]error{nil}, true, 1, true, false, context.Background(), true},
		"no":                     {[]error{nil}, false, 1, false, false, context.Background(), false},
		"it starts, and then no": {[]error{silent, silent, nil}, false, 3, false, false, context.Background(), false},
		"it never answers: a wrong address can be what stops it": {[]error{silent}, false, 11, true, true, context.Background(), false},
		"its socket refuses":                                {[]error{refuses}, false, 11, true, true, context.Background(), false},
		"no socket, and its status is fresh: it runs":       {[]error{silent}, false, 11, false, false, context.Background(), true},
		"it takes the question and does not answer":         {[]error{slow}, false, 11, false, false, context.Background(), false},
		"another user serves the socket":                    {[]error{errors.New("ha: the socket is served by user 7, not 8")}, false, 11, false, false, context.Background(), false},
		"it runs and has not had the time to hear its peer": {[]error{ha.ErrStarting}, false, 11, false, false, context.Background(), false},
		"this process ends":                                 {[]error{silent}, false, 1, false, false, ended, false},
	} {
		now, asked, logged := time.Unix(1000, 0), 0, false
		err := pathsReady(x.ctx, func() (bool, error) {
			e := x.answers[min(asked, len(x.answers)-1)]
			asked++
			return e == nil && x.may, e
		}, func() bool { return x.fresh }, func() time.Time { return now }, func(d time.Duration) { now = now.Add(d) }, func(string, ...any) { logged = true })
		if (err == nil || errors.Is(err, cfgstore.ErrPathsUnchecked)) != x.ok || errors.Is(err, cfgstore.ErrPathsUnchecked) != x.logged || asked != x.asked || logged != x.logged {
			t.Errorf("%s: %v, asked %d, logged %v", name, err, asked, logged)
		}
	}
}
