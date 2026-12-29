// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// The look before a restart that a change of the configuration asks for says how many 911 calls still ring.
func TestTheLookBeforeARestart(t *testing.T) {
	ringing := strings.NewReplacer(`"state":4`, `"state":2`, `"media":"1"`, `"urgent":"1"`).Replace(strings.SplitAfter(calls, "\n")[0])
	for name, c := range map[string]struct {
		listing string
		down    bool
		role    string
		want    int // -1: nothing is said, so the helper takes it that nobody knows
		unit    string
	}{
		"no 911 call rings":                       {strings.SplitAfter(calls, "\n")[0], false, "", 0, ""},
		"a 911 call rings":                        {ringing, false, "", 1, ""},
		"the standby holds copies":                {ringing, false, "standby", 0, ""},
		"the service is stopped":                  {ringing, true, "", 0, "ActiveState=inactive\nSubState=dead\n"},
		"the service has failed":                  {ringing, true, "", 0, "ActiveState=failed\nSubState=failed\n"},
		"the service waits to be started again":   {ringing, true, "", 0, "ActiveState=activating\nSubState=auto-restart\n"},
		"the service runs and does not answer":    {ringing, true, "", -1, "ActiveState=active\nSubState=running\n"},
		"the service is stopping":                 {ringing, true, "", -1, "ActiveState=deactivating\nSubState=stop-sigterm\n"},
		"neither the service nor systemd answers": {ringing, true, "", -1, ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			o := options{dir: dir, guard: filepath.Join(t.TempDir(), "guard.json"), haStatus: filepath.Join(t.TempDir(), "ha", "status.json"), stdout: io.Discard, stderr: io.Discard}
			if c.role != "" {
				b, err := json.Marshal(map[string]any{"time": time.Now(), "conditions": []string{}, "role": c.role, "term": 1})
				if err == nil {
					err = os.MkdirAll(filepath.Dir(o.haStatus), 0o700)
				}
				if err == nil {
					err = os.WriteFile(o.haStatus, b, 0o600)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			old := signallingUnit
			t.Cleanup(func() { signallingUnit = old })
			signallingUnit = func(context.Context) (string, error) {
				if c.unit == "" {
					return "", errors.New("systemd does not answer")
				}
				return c.unit, nil
			}
			st := &keepcalls.Store{Dir: dir, Now: time.Now, Up: uptime}
			rpc := func(method string, args ...any) ([]any, error) {
				if c.down {
					return nil, errors.New("no socket")
				}
				if method != "dlg.dump_file" {
					return nil, nil
				}
				f, err := os.OpenFile(args[0].(string), os.O_WRONLY|os.O_APPEND, 0)
				if err != nil {
					return nil, err
				}
				_, err = f.WriteString(c.listing)
				return nil, errors.Join(err, f.Close())
			}
			// told to stop waiting: the answer is what it sees by then, so the test does not sit out the wait
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			began := time.Now()
			err := o.look(ctx, st, rpc)
			var g keepcalls.Guard
			if c.want < 0 {
				if _, serr := os.Stat(o.guard); err == nil || !os.IsNotExist(serr) {
					t.Errorf("it was said that none rings: %v %v", err, serr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := keepcalls.ReadJSON(o.guard, &g); err != nil || g.Ringing != c.want || g.Time.Before(began) {
				t.Errorf("%+v %v", g, err)
			}
		})
	}
}

// The last look (-settle) marks what it found as settled, and the stop that follows takes the mark once.
func TestTheLastLookMarksTheStopThatFollows(t *testing.T) {
	ringing := strings.Replace(strings.SplitAfter(calls, "\n")[0], `"state":4`, `"state":2`, 1)
	dir := t.TempDir()
	o := options{dir: dir, guard: filepath.Join(t.TempDir(), "guard.json"), haStatus: filepath.Join(t.TempDir(), "none"), stdout: io.Discard, stderr: io.Discard}
	rpc := func(method string, args ...any) ([]any, error) {
		if method != "dlg.dump_file" {
			return nil, nil
		}
		return nil, os.WriteFile(args[0].(string), []byte(ringing), 0o600) //nolint:gosec // the test's own file
	}
	st := &keepcalls.Store{Dir: dir, Now: time.Now, Up: uptime}
	read := func() (g keepcalls.Guard) {
		t.Helper()
		if err := keepcalls.ReadJSON(o.guard, &g); err != nil {
			t.Fatal(err)
		}
		return g
	}
	if err := o.look(t.Context(), st, rpc); err != nil || read().Settled || o.settledJustNow() {
		t.Fatalf("the first look: %v %+v", err, read())
	}
	o.settleCalls = true
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // the test does not sit out the wait
	if err := o.look(ctx, st, rpc); err != nil || !read().Settled {
		t.Fatalf("the last look: %v %+v", err, read())
	}
	if !o.settledJustNow() {
		t.Error("the stop does not see it")
	}
	if o.settledJustNow() {
		t.Error("it holds for a second stop")
	}
	for name, g := range map[string]keepcalls.Guard{
		"an old one":           {Time: time.Now().Add(-time.Minute), Settled: true},
		"one that was refused": {Time: time.Now(), Ringing: 1, Settled: true},
	} {
		if err := keepcalls.WriteJSON(o.guard, g); err != nil {
			t.Fatal(err)
		}
		if o.settledJustNow() {
			t.Error(name)
		}
	}
}
