// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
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

// The signalling service waits for a relay that is on its way, and never long: nobody reaches 911 meanwhile.
func TestTheWaitForTheRelayHasAnEnd(t *testing.T) {
	was := relayUnit
	t.Cleanup(func() { relayUnit = was })
	const loaded = "LoadState=loaded\n"
	up, starting := loaded+"ActiveState=active\nSubState=running\n", loaded+"ActiveState=activating\nSubState=start\nJob=7\n"
	again := loaded + "ActiveState=activating\nSubState=auto-restart\n"
	for name, c := range map[string]struct {
		says []string // one a second; the last one stays
		fail bool
		wait time.Duration // at most
		gone bool
	}{
		"it runs":                       {[]string{up}, false, 0, false},
		"its restart has not begun yet": {[]string{up + "Job=7\n", starting, up}, false, 2 * time.Second, false},
		"it starts":                     {[]string{starting, starting, starting, up}, false, 3 * time.Second, false},
		"it hangs at its start":         {[]string{starting}, false, 15 * time.Second, true},
		"it hangs at its stop":          {[]string{loaded + "ActiveState=deactivating\nSubState=stop-sigterm\nJob=7\n"}, false, 15 * time.Second, true},
		"it has failed":                 {[]string{loaded + "ActiveState=failed\nSubState=failed\n"}, false, 0, true},
		"nobody starts it":              {[]string{loaded + "ActiveState=inactive\nSubState=dead\n"}, false, 0, true},
		"it fails again and again":      {[]string{again, again, again, starting, again}, false, 7 * time.Second, true},
		"it crashed and is back":        {[]string{again, again, again, starting, up}, false, 4 * time.Second, false},
		"systemd does not know it":      {[]string{"LoadState=not-found\nActiveState=inactive\n"}, false, 0, false},
		"systemd does not answer":       {[]string{""}, true, 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				relayUnit = func(context.Context) (string, error) {
					if c.fail {
						return "", os.ErrPermission
					}
					return c.says[min(int(time.Since(start)/time.Second), len(c.says)-1)], nil
				}
				gone := waitForRelay(t.Context(), keepcalls.Plan{Relay: "127.0.0.1:2223"})
				if took := time.Since(start); gone != c.gone || took > c.wait+400*time.Millisecond || c.wait > 0 && took < c.wait-time.Second {
					t.Errorf("gone %v after %v", gone, took)
				}
				// a relay on another host is not this one's
				if start := time.Now(); waitForRelay(t.Context(), keepcalls.Plan{}) || time.Since(start) != 0 {
					t.Error("it waited for a relay that is not here")
				}
			})
		})
	}
	if all := relayWait + 3*relayAnswer; all > 20*time.Second {
		t.Errorf("a start may wait %v for the relay", all)
	}
}

// Processes of the service may still answer when its main one was killed: that is no end somebody asked for.
func TestAKilledServiceWasNotAskedToEnd(t *testing.T) {
	gone := exec.CommandContext(context.Background(), "true")
	if err := gone.Run(); err != nil {
		t.Fatal(err)
	}
	for pid, want := range map[int]bool{gone.Process.Pid: false, os.Getpid(): true} {
		t.Setenv("MAINPID", strconv.Itoa(pid))
		st := &keepcalls.Store{Dir: t.TempDir(), Now: time.Now, Up: uptime}
		o := options{stdout: io.Discard, stderr: io.Discard, haStatus: filepath.Join(t.TempDir(), "none")}
		_ = o.drain(t.Context(), st, func(method string, _ ...any) ([]any, error) {
			if method == "dlg.stats_active" {
				return nil, nil
			}
			return nil, os.ErrInvalid
		})
		if _, err := os.Stat(filepath.Join(st.Dir, "asked")); (err == nil) != want {
			t.Errorf("asked: %v, want %v", err == nil, want)
		}
	}
}

// A wait ends when the other node has the role, and not for the moment after a crash of the HA service in which nobody has it.
func TestTheWaitLooksAtTheRole(t *testing.T) {
	at := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	heard := func(role, peer string) ha.NodeStatus {
		return ha.NodeStatus{Role: role, Pair: &ha.PairStatus{Peer: ha.PairPeer{Role: peer}}}
	}
	var w roleWatch
	for i, c := range []struct {
		at   time.Duration
		n    ha.NodeStatus
		gone bool
	}{
		{0, ha.NodeStatus{}, false}, // no pair
		{0, heard("active", "standby"), false},
		{1 * time.Second, heard("standby", "standby"), false},
		{8 * time.Second, heard("standby", "unknown"), false},
		{9 * time.Second, heard("active", "standby"), false}, // back in the role
		{12 * time.Second, heard("standby", "standby"), false},
		{21 * time.Second, heard("standby", "standby"), false},
		{22 * time.Second, ha.NodeStatus{Role: "standby"}, true}, // the last word of a service that was stopped
		{23 * time.Second, heard("standby", "active"), true},
	} {
		if got := w.gone(c.n, at.Add(c.at)); got != c.gone {
			t.Errorf("%d: %v", i, got)
		}
	}
	if w = (roleWatch{}); !w.gone(heard("standby", "active"), at) {
		t.Error("the other node has the role")
	}
}
