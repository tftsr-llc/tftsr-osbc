// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

func command(t *testing.T, script, what string, more ...string) (code int, dir, stdout, stderr string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kamailio.cfg"), []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "calls"), 0o700); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	code = run(t.Context(), append([]string{what, "-dir", filepath.Join(dir, "calls"), "-script", filepath.Join(dir, "kamailio.cfg"), "-result", filepath.Join(dir, "result.json"),
		"-drained", filepath.Join(dir, "drained.json"), "-now", filepath.Join(dir, "now.json"), "-socket", filepath.Join(dir, "none"), "-ha-status", filepath.Join(dir, "none")}, more...), &out, &errs)
	return code, dir, out.String(), errs.String()
}

func TestTheFirstStartHasEmptyTables(t *testing.T) {
	code, dir, out, errs := command(t, keepcalls.Plan{Licensed: "licensed", Topology: true}.Line()+"\n", "restore")
	if code != 0 || out != "" || errs != "" {
		t.Fatal(code, out, errs)
	}
	for _, n := range []string{"version", "dialog", "dialog_vars", "calls", "topo"} {
		if fi, err := os.Stat(filepath.Join(dir, "calls", n)); err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s: %v", n, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "result.json")); err != nil {
		t.Error(err)
	}
}

// The script of the release before has no line for this command, and reads none of the tables.
func TestAScriptOfAnotherReleaseIsLeftAlone(t *testing.T) {
	code, dir, _, errs := command(t, "#!KAMAILIO\n", "restore")
	if e, _ := os.ReadDir(filepath.Join(dir, "calls")); code != 1 || errs == "" || len(e) != 0 {
		t.Error(code, errs, e)
	}
}

func TestAServiceThatIsDownIsNotWaitedFor(t *testing.T) {
	start := time.Now()
	if code, _, _, errs := command(t, "", "drain"); code != 1 || !strings.Contains(errs, "nothing to wait for") {
		t.Error(code, errs)
	}
	// the start failed: systemd says which process it was
	gone := exec.CommandContext(context.Background(), "true")
	if err := gone.Run(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MAINPID", strconv.Itoa(gone.Process.Pid))
	if code, _, _, errs := command(t, "", "confirm"); code != 1 || !strings.Contains(errs, "does not answer") {
		t.Error(code, errs)
	}
	if took := time.Since(start); took > 8*time.Second {
		t.Errorf("it took %v", took)
	}
}

// A standby holds copies of the calls of the other node: nobody is cut when it restarts, so it waits for nobody.
func TestAStandbyDoesNotWait(t *testing.T) {
	for role, code := range map[string]int{"standby": 0, "active": 1} { // nothing answers here: only who wants to wait notices
		file := filepath.Join(t.TempDir(), "status.json")
		b, err := json.Marshal(map[string]any{"time": time.Now(), "conditions": []string{}, "role": role, "term": 1})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if got, _, _, errs := command(t, "", "drain", "-ha-status", file); got != code {
			t.Errorf("%s: exit %d %s", role, got, errs)
		}
	}
}

func TestTheUsage(t *testing.T) {
	var out bytes.Buffer
	for _, args := range [][]string{nil, {"other"}, {"restore", "x"}, {"restore", "-nothing"}} {
		if code := run(t.Context(), args, &out, &out); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

func TestTheUnitsKeepTheCalls(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", "packaging", name)) //nolint:gosec // fixed paths of the repository
		if err != nil {
			t.Fatal(err)
		}
		return "\n" + string(b)
	}
	folder := []string{"\nRuntimeDirectory=" + strings.TrimPrefix(keepcalls.StateDir, "/run/") + "\n", "\nRuntimeDirectoryMode=0700\n", "\nRuntimeDirectoryPreserve=yes\n"}
	service, watch := read("sbc/osbc-hardening.conf"), read("sbc/osbc-keepcalls.service")
	// none of them with more rights than the service ("+"), and none keeps it from starting or stopping ("-")
	for _, want := range append(folder, "\nExecStartPre=-/usr/sbin/osbc-keepcalls restore\n", "\nExecStartPost=-/usr/sbin/osbc-keepcalls confirm\n", "\nExecStop=-/usr/sbin/osbc-keepcalls drain\n", "\nExecStopPost=-/usr/sbin/osbc-keepcalls ended\n", "\nTimeoutStopSec=165\n") {
		if !strings.Contains(service, want) {
			t.Errorf("the drop-in of the signalling service lacks %q", strings.TrimSpace(want))
		}
	}
	if keepcalls.LongestWait > 155*time.Second {
		t.Error("the unit ends the wait before it is over")
	}
	for _, want := range append(folder, "\nUser=kamailio\n", "\nExecStart=/usr/sbin/osbc-keepcalls watch\n", "\nCapabilityBoundingSet=\n", "\nNoNewPrivileges=yes\n", "\nIPAddressDeny=any\n", "\nRestrictAddressFamilies=AF_UNIX\n",
		"\nProtectSystem=strict\n", "\nReadWritePaths=/run/kamailio\n", "\nLimitCORE=0\n") {
		if !strings.Contains(watch, want) {
			t.Errorf("osbc-keepcalls.service lacks %q", strings.TrimSpace(want))
		}
	}
	// an instance has no folder of its own: two of them would take each other's calls
	if strings.Contains(read("sbc/osbc-hardening-instance.conf"), "keepcalls") {
		t.Error("the instance unit uses the folder of the main service")
	}
	if !strings.Contains(read("osbc/units-enabled"), "\nosbc-keepcalls.service\n") {
		t.Error("the copy is not enabled")
	}
	image, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"./cmd/osbc-keepcalls", "/usr/sbin/osbc-keepcalls", "osbc-keepcalls.service"} {
		if !strings.Contains(image, want) {
			t.Errorf("the image lacks %s", want)
		}
	}
}
