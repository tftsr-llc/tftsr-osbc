// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

type ringingHost struct {
	countingApplier
	cut int
}

func (*ringingHost) Apply(config.Config) error { return &keepcalls.RingingError{Calls: 1} }

func (r *ringingHost) ApplyCutting(c config.Config) error {
	r.cut++
	return r.countingApplier.Apply(c)
}

// A change of the console is refused while a 911 call rings, says how the console goes on all the same, and does so with -cut-ringing, which is recorded.
func TestTheConsoleRefusesWhileA911CallRings(t *testing.T) {
	run, d, ap := hostConfigDir(t)
	seed(t, d, ap)
	rh := &ringingHost{}
	firstApplier = func(string) (cfgstore.Applier, error) { return rh, nil }
	args := []string{"web-allow", "-sources", "10.0.0.0/8"}
	n, out := run("", args...)
	if n != 1 || !strings.Contains(out, "911 call is still ringing") || !strings.Contains(out, keepcalls.CutRingingPhrase) || strings.Contains(out, "end the command with the word anyway") || !strings.Contains(out, "cannot cut it") || rh.cut != 0 {
		t.Fatal(n, out)
	}
	if got := inForce(t, d).Management().AllowedSources[0]; got != "10.0.0.0/24" {
		t.Fatal(got)
	}
	if n, out := run("", append(args, "-cut-ringing")...); n != 0 || rh.cut != 1 {
		t.Fatal(n, out)
	}
	// only a command that has the word is told to use it
	if n, out := run("", "rollback", "-version", "1"); n != 1 || !strings.Contains(out, "end the command with the word anyway") {
		t.Fatal(n, out)
	}
	if n, out := run("", "rollback", "-version", "1", "-cut-ringing"); n != 0 {
		t.Fatal(n, out)
	}
	lines := auditLines(t, d)
	if last := lines[len(lines)-1]; !strings.Contains(last, keepcalls.CutRingingPhrase) {
		t.Errorf("not recorded: %s", last)
	}
}

type leftOverHost struct {
	countingApplier
	left int
}

func (r *leftOverHost) ApplyLeftOver(c config.Config, _ bool) error {
	r.left++
	return r.Apply(c)
}

// The console's rollback, which asked about the audio, restarts what was left on other files, also to the version that is in force.
func TestTheConsoleRollbackRestartsWhatWasLeft(t *testing.T) {
	run, d, ap := hostConfigDir(t)
	seed(t, d, ap)
	lh := &leftOverHost{}
	firstApplier = func(string) (cfgstore.Applier, error) { return lh, nil }
	root := t.TempDir()
	if err := keepcalls.MarkStale(root, true); err != nil {
		t.Fatal(err)
	}
	args := []string{"rollback", "-version", "1", "-run-root", root}
	if n, out := run("", args...); n != 0 || !strings.Contains(out, "in force already") || lh.left != 0 {
		t.Fatal(n, out, lh.left)
	}
	if n, out := run("", append(args, "-restart-left-over")...); n != 0 || lh.left != 1 {
		t.Fatal(n, out, lh.left)
	}
}
