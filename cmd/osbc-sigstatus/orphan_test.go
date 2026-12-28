// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// A standby's copies become the calls it takes over: only the active node of a pair removes the ones without a transaction.
func TestOnlyTheActiveNodeRemovesCallsWithoutATransaction(t *testing.T) {
	defer func(f func(time.Time) bool) { isActive = f }(isActive)
	for _, active := range []bool{false, true} {
		isActive = func(time.Time) bool { return active }
		var asked []string
		inner := rpcOf("a@x")
		rpc := func(method string, args ...any) ([]any, error) {
			asked = append(asked, method)
			return inner(method, args...)
		}
		dir := t.TempDir()
		var so, se bytes.Buffer
		if code := run([]string{"publish", "-out", filepath.Join(dir, "s.json"), "-dialogs-out", filepath.Join(dir, "d.json")}, &so, &se, fake, rpc, time.Now, 1000); code != 0 {
			t.Fatal(se.String())
		}
		briefings := 0
		for _, m := range asked {
			if m == "dlg.briefing" {
				briefings++
			}
		}
		if want := map[bool]int{false: 1, true: 2}[active]; briefings != want {
			t.Errorf("active %v: %q", active, slices.Clone(asked))
		}
	}
}
