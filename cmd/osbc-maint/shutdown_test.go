// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	root := t.TempDir()
	h := &host{system: "running"}
	var out, errs bytes.Buffer
	if code := run([]string{"shutdown-wait", "-stopping", "-root", root}, &out, &errs, h.run); code != 0 {
		t.Fatalf("%d %s", code, errs.String())
	}
	if len(h.cmds) != 1 || out.Len() != 0 {
		t.Fatalf("%q %q", h.cmds, out.String())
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
