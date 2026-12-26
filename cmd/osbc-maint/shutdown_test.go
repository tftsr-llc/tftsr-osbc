// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/shutdown"

	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
)

// host plays systemd for a shutdown: whether the system is going down, and the services that are not running.
type host struct {
	system string
	cmds   []string
}

func (h *host) run(name string, args ...string) ([]byte, error) {
	h.cmds = append(h.cmds, name+" "+strings.Join(args, " "))
	if len(args) > 0 && args[0] == "is-system-running" {
		if h.system == "running" {
			return []byte("running\n"), nil
		}
		return []byte(h.system + "\n"), errors.New("exit status 1") // as systemctl answers
	}
	return []byte("ActiveState=inactive\n"), nil
}

func records(t *testing.T, root string) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(root, spool.Dir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	all := ""
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // a test
		if err != nil {
			t.Fatal(err)
		}
		all += string(b) + "\n"
	}
	return all
}

// A restart of the unit (an upgrade of the package) is no shutdown.
func TestTheUnitWaitsOnlyWhenTheSystemGoesDown(t *testing.T) {
	for _, system := range []string{"running", "degraded"} {
		h := &host{system: system}
		var out, errs bytes.Buffer
		if code := run([]string{"shutdown-wait", "-stopping", "-root", t.TempDir()}, &out, &errs, h.run); code != 0 {
			t.Fatalf("%d %s", code, errs.String())
		}
		if len(h.cmds) != 1 || out.Len() != 0 {
			t.Fatalf("%s: %q %q", system, h.cmds, out.String())
		}
	}
	// no answer, or another one, is not a sign that the system runs on
	for _, system := range []string{"", "maintenance", "unknown"} {
		h := &host{system: system}
		var out, errs bytes.Buffer
		if code := run([]string{"shutdown-wait", "-stopping", "-root", t.TempDir()}, &out, &errs, h.run); code != 0 || out.Len() == 0 {
			t.Fatalf("%q: no wait: %d %q", system, code, out.String())
		}
	}
}

func TestAShutdownAskedFromOutsideIsWaitedForAndRecorded(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, spool.Dir), 0o700); err != nil {
		t.Fatal(err)
	}
	h := &host{system: "stopping"}
	var out, errs bytes.Buffer
	// nothing runs, so no call is up: the wait is the few seconds in which "no call" is not yet believed
	if code := run([]string{"shutdown-wait", "-stopping", "-root", root}, &out, &errs, h.run); code != 0 {
		t.Fatalf("%d %s", code, errs.String())
	}
	if !strings.Contains(out.String(), "no call is left") {
		t.Errorf("journal: %q", out.String())
	}
	r := records(t, root)
	for _, want := range []string{`"console.shutdown"`, `"stage":"begin"`, `"stage":"end"`, `"outcome":"drained"`} {
		if !strings.Contains(r, want) {
			t.Errorf("records lack %s: %s", want, r)
		}
	}
	if !strings.Contains(strings.Join(h.cmds, "\n"), "systemctl --no-block stop osbc-console@*.service") {
		t.Errorf("the commands of the console are not ended: %q", h.cmds)
	}
}

func TestAForceSaysNotToWait(t *testing.T) {
	old := geteuid
	geteuid = func() int { return 0 }
	defer func() { geteuid = old }()
	root := t.TempDir()
	var out, errs bytes.Buffer
	if code := run([]string{"shutdown-force", "-root", root}, &out, &errs, stopped); code != 0 {
		t.Fatalf("%d %s", code, errs.String())
	}
	if _, err := os.Stat(filepath.Join(root, "run/osbc-shutdown/force")); err != nil {
		t.Error(err)
	}
	geteuid = func() int { return 1000 }
	if code := run([]string{"shutdown-force", "-root", root}, &out, &errs, stopped); code == 0 {
		t.Error("not root")
	}
}

func TestOnlyAWaitThatRunsAndIsNotQueuedIsCancelled(t *testing.T) {
	old := geteuid
	geteuid = func() int { return 0 }
	defer func() { geteuid = old }()
	root := t.TempDir()
	cancel := func(system string) (int, string) {
		var out, errs bytes.Buffer
		code := run([]string{"shutdown-cancel", "-root", root}, &out, &errs, (&host{system: system}).run)
		return code, errs.String()
	}
	if code, said := cancel("running"); code == 0 || !strings.Contains(said, "no shutdown is waiting") {
		t.Errorf("%d %q", code, said)
	}
	status := filepath.Join(root, "run/osbc-shutdown/status.json")
	if err := os.MkdirAll(filepath.Dir(status), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(status, []byte(`{"time":"`+time.Now().UTC().Format(time.RFC3339Nano)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, said := cancel("stopping"); code == 0 || !strings.Contains(said, "cannot be cancelled") {
		t.Errorf("%d %q", code, said)
	}
	if code, said := cancel("running"); code != 0 {
		t.Errorf("%d %q", code, said)
	}
}

// Calls that a killed wait left refused are taken again, but never while the system goes down.
func TestTidyActsOnlyWhileTheSystemRuns(t *testing.T) {
	old := geteuid
	geteuid = func() int { return 0 }
	defer func() { geteuid = old }()
	root := t.TempDir()
	marker := filepath.Join(root, "run/osbc-shutdown/refusing")
	if err := os.MkdirAll(filepath.Dir(marker), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("2026-01-01T00:00:00Z\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		system string
		stays  bool
	}{{"stopping", true}, {"", true}, {"running", false}} {
		var out, errs bytes.Buffer
		if code := run([]string{"shutdown-tidy", "-root", root}, &out, &errs, (&host{system: c.system}).run); code != 0 {
			t.Fatalf("%d %s", code, errs.String())
		}
		if _, err := os.Stat(marker); (err == nil) != c.stays {
			t.Errorf("%q: %v", c.system, err)
		}
	}
}

// "maintenance resume", in the console or the web interface, ends the refusal of a wait that runs, which would set it again a second later.
func TestAResumeThatAPersonAsksForTellsTheWait(t *testing.T) {
	old := geteuid
	geteuid = func() int { return 0 }
	defer func() { geteuid = old }()
	root := t.TempDir()
	start := time.Now().Add(-time.Second)
	var out, errs bytes.Buffer
	run([]string{"resume", "-root", root, "-state-dir", t.TempDir()}, &out, &errs, (&host{system: "running"}).run) // whether it can tell the service is not the point
	if !shutdown.CancelledSince(root, start) {
		t.Errorf("the wait is not told: %s %s", out.String(), errs.String())
	}
}
