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

// The shutdown that could not be asked for because one is under way is not one that does not come.
func TestAnAbortDoesNothingWhileTheSystemGoesDown(t *testing.T) {
	old := geteuid
	geteuid = func() int { return 0 }
	defer func() { geteuid = old }()
	root := t.TempDir()
	dir := filepath.Join(root, "run/osbc-shutdown")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"force", "passed", "refusing"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("2026-01-01T00:00:00Z\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h := &host{system: "stopping"}
	var out, errs bytes.Buffer
	if code := run([]string{"shutdown-abort", "-root", root}, &out, &errs, h.run); code != 0 || !strings.Contains(out.String(), "going down") {
		t.Fatalf("%d %q %q", code, out.String(), errs.String())
	}
	if len(h.cmds) != 1 {
		t.Errorf("the signalling service was told something: %q", h.cmds)
	}
	for _, name := range []string{"force", "passed", "refusing"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Error(err)
		}
	}
}

// "cancelled" is said when the wait has said so, not when it was only asked.
func TestACancelIsReportedOnceTheWaitHasEnded(t *testing.T) {
	old, patience := geteuid, cancelPatience
	geteuid, cancelPatience = func() int { return 0 }, 2*time.Second
	defer func() { geteuid, cancelPatience = old, patience }()
	for _, c := range []struct {
		outcome, refusing string
		done              bool
		says              string
	}{
		{"cancelled", "", true, "cancelled"},
		{"cancelled", "x", false, "may still be refused"},
		{"limit", "", false, "too late"},
		{"", "", false, "has not answered"},
	} {
		root := t.TempDir()
		dir := filepath.Join(root, "run/osbc-shutdown")
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		put := func(name, content string) {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Error(err)
			}
		}
		put("status.json", `{"time":"`+time.Now().UTC().Format(time.RFC3339Nano)+`"}`)
		if c.refusing != "" {
			put("refusing", c.refusing)
		}
		done := make(chan struct{})
		go func() { // the wait
			defer close(done)
			for i := 0; c.outcome != "" && i < 200; i++ {
				if _, err := os.Stat(filepath.Join(dir, "cancel")); err == nil {
					put("result.json", `{"time":"`+time.Now().UTC().Format(time.RFC3339Nano)+`","outcome":"`+c.outcome+`","calls":1}`)
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
		var out, errs bytes.Buffer
		code := run([]string{"shutdown-cancel", "-root", root}, &out, &errs, (&host{system: "running"}).run)
		<-done
		if (code == 0) != c.done || !strings.Contains(out.String()+errs.String(), c.says) {
			t.Errorf("%+v: %d %q %q", c, code, out.String(), errs.String())
		}
	}
}

// The relay of this host runs and cannot be asked: what it carries is not known, and the wait does not take that for none.
func TestTheWaitDoesNotTakeARelayThatCannotBeAskedForASilentOne(t *testing.T) {
	root := t.TempDir()
	if err := shutdown.Force(root, time.Now()); err != nil { // the wait ends at its first round
		t.Fatal(err)
	}
	h := &host{system: "stopping"}
	up := func(name string, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "show rtpengine -p ActiveState" {
			return []byte("ActiveState=active\n"), nil
		}
		return h.run(name, args...)
	}
	var out, errs bytes.Buffer
	if code := run([]string{"shutdown-wait", "-stopping", "-root", root}, &out, &errs, up); code != 0 {
		t.Fatalf("%d %s", code, errs.String())
	}
	if strings.Contains(out.String(), "no call is left") || !strings.Contains(out.String(), "forced") {
		t.Fatalf("%q", out.String())
	}
}
