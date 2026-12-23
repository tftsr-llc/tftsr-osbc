// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

// Each call of systemctl enable makes systemd read all its units again. One call for each unit took over a minute on a busy host: the step was killed, and a
// rollback failed with it.
func TestTheUnitsAreEnabledInOneCall(t *testing.T) {
	b, err := os.ReadFile("../../packaging/osbc/osbc-settle")
	if err != nil {
		t.Fatal(err)
	}
	_, last, ok := strings.Cut(string(b), "# A unit that an operator masked")
	if !ok {
		t.Fatal("the step that enables the units is not where this test looks for it")
	}
	d := t.TempDir()
	write := func(name, s string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(d, name), []byte(s), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("units", "# a comment\na.service\nmasked.service\nb.timer\n", 0o600)
	write("systemctl", "#!/bin/sh\necho \"$@\" >> "+d+"/calls\n[ ! -e "+d+"/fail ]\n", 0o700) //nolint:gosec // a program of the test
	if err := os.Symlink("/dev/null", filepath.Join(d, "masked.service")); err != nil {
		t.Fatal(err)
	}
	script := "set -eu\n#" + strings.NewReplacer("/usr/share/osbc/units-enabled", d+"/units", "/etc/systemd/system", d).Replace(last)
	run := func() error {
		c := exec.CommandContext(t.Context(), "/bin/sh", "-c", script) //nolint:gosec // the script of this repository
		c.Env = []string{"PATH=" + d + ":/usr/bin:/bin"}
		return c.Run()
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(d, "calls")); string(got) != "--quiet enable a.service b.timer\n" { //nolint:gosec // a file of the test
		t.Errorf("%q", got)
	}
	write("fail", "", 0o600)
	if run() == nil {
		t.Error("units that could not be enabled were not reported")
	}
}

// A step that is killed for its time is a failed upgrade or, worse, a failed rollback: each has more than a slow and busy host needs. A stop of the management
// service waits for a change that is being applied (TimeoutStopSec of osbc-api.service, 1140 s).
func TestTheStepsOfAnUpgradeHaveTime(t *testing.T) {
	for name, least := range map[string]time.Duration{"osbc-settle": 5 * time.Minute, "kamailio": 5 * time.Minute, "systemctl": 1140*time.Second + time.Second} {
		if got := upgrade.ExecTimeouts[name]; got < least {
			t.Errorf("%s is stopped after %v", name, got)
		}
	}
}
