// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// A start that follows one which lost calls does not overwrite that loss with its own "nothing".
func TestTheNextStartKeepsWhatTheOneBeforeLost(t *testing.T) {
	dir := t.TempDir()
	o := options{dir: dir, script: filepath.Join(dir, "cfg"), result: filepath.Join(t.TempDir(), "result.json"), stdout: io.Discard, stderr: io.Discard}
	if err := os.WriteFile(o.script, []byte(keepcalls.Plan{Licensed: "licensed"}.Line()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lost := keepcalls.Result{Time: time.Now().Add(-time.Minute), LeftOut: 2, Problem: "it has ended 3 times"}
	if err := keepcalls.WriteJSON(o.result, lost); err != nil {
		t.Fatal(err)
	}
	if err := o.restore(t.Context(), &keepcalls.Store{Dir: dir, Now: time.Now, Up: uptime}); err != nil {
		t.Fatal(err)
	}
	var got keepcalls.Result
	if err := keepcalls.ReadJSON(o.result, &got); err != nil || got.Earlier == nil || got.Earlier.LeftOut != 2 {
		t.Fatalf("%+v %v", got, err)
	}
}
