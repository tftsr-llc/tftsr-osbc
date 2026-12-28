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
		want    int
	}{
		"no 911 call rings":        {strings.SplitAfter(calls, "\n")[0], false, "", 0},
		"a 911 call rings":         {ringing, false, "", 1},
		"the service does not run": {ringing, true, "", 0},
		"the standby holds copies": {ringing, false, "standby", 0},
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
			if err := o.look(ctx, st, rpc); err != nil {
				t.Fatal(err)
			}
			var g keepcalls.Guard
			if err := keepcalls.ReadJSON(o.guard, &g); err != nil || g.Ringing != c.want || g.Time.Before(began) {
				t.Errorf("%+v %v", g, err)
			}
		})
	}
}
