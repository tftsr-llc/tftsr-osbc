// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// What the reaper cannot release it publishes, for a person (and nothing on a standby).
func TestTheReaperPublishesTheSessionsThatStay(t *testing.T) {
	args, f := lab(t, []string{"live"}, 10)
	s := f.calls["orphan"]
	s.Emergency = true
	f.calls["orphan"] = s
	out := filepath.Join(t.TempDir(), "held.json")
	if code, _, errs := exec(append(args, "-held-out", out), f, 1000); code != 0 {
		t.Fatal(code, errs)
	}
	l, err := relay.ReadHeld(out, now)
	if err != nil || len(l.Sessions) != 1 || l.Sessions[0].CallID != "orphan" || !l.Sessions[0].Emergency {
		t.Fatalf("%v %+v", err, l)
	}
	// the node became the standby: the list of the active time is taken away
	f.foreign = 2
	if code, _, errs := exec(append(args, "-held-out", out), f, 1000); code != 0 {
		t.Fatal(code, errs)
	}
	if _, err := relay.ReadHeld(out, now); err == nil {
		t.Error("a standby keeps a list to release from")
	}
}

func TestAListThatCannotBeWrittenIsSaid(t *testing.T) {
	args, f := lab(t, []string{"live"}, 10)
	code, _, errs := exec(append(args, "-held-out", filepath.Join(t.TempDir(), "no", "held.json")), f, 1000)
	if code != 0 || !strings.Contains(errs, "was not published") {
		t.Error(code, errs)
	}
}
