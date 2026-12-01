// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// lines are the lines of a shipped file that are not comments.
func lines(t *testing.T, rel string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", rel)) //nolint:gosec // a file of this repository
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

func has(ls []string, want string) bool {
	for _, l := range ls {
		if l == want {
			return true
		}
	}
	return false
}

// What the clock guard needs from the units that ship: each of these lines was found, by review or by a test in a container, to matter.
func TestTheShippedUnitsKeepWhatTheClockGuardNeeds(t *testing.T) {
	timer := lines(t, "packaging/sbc/osbc-license-publish.timer")
	if !has(timer, "OnUnitActiveSec=5min") || !has(timer, "OnBootSec=1min") {
		t.Errorf("the look interval caps how much time of a boot goes uncounted, and PublishMaxAge is sized for it: %v", timer)
	}
	pub := lines(t, "packaging/sbc/osbc-license-publish.service")
	for _, want := range []string{"StartLimitIntervalSec=0", "TimeoutStartSec=2min", "ReadWritePaths=-/var/spool/osbc-license", "SystemCallFilter=@system-service adjtimex", "StateDirectory=osbc-license", "After=time-sync.target"} {
		if !has(pub, want) {
			t.Errorf("osbc-license-publish.service lacks %q", want)
		}
	}
	ack := lines(t, "packaging/sbc/osbc-license-clock-ack.path")
	if !has(ack, "PathExists=/var/spool/osbc-license/ack-clock.json") {
		t.Errorf("%v", ack)
	}
	for _, f := range []string{"packaging/sbc/osbc-apply.service", "packaging/sbc/osbc-license-publish.service"} {
		for _, l := range lines(t, f) {
			// ProtectClock denies adjtimex whatever SystemCallFilter says; ProcSubset=pid hides /proc/uptime and the boot id
			if l == "ProtectClock=yes" || l == "ProcSubset=pid" {
				t.Errorf("%s has %s: the clock guard cannot read the clock state under it", f, l)
			}
		}
	}
	if !has(lines(t, "packaging/sbc/osbc-apply.service"), "SystemCallFilter=@system-service adjtimex") {
		t.Error("osbc-apply.service lacks adjtimex")
	}
}

// The sample chrony.conf of the subscription clause must step the clock whenever it is off, not slew a large offset after boot.
func TestTheSampleChronyConfigurationStepsAlways(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "LICENSING.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	for _, want := range []string{"server time.google.com iburst", "pool 2.rhel.pool.ntp.org iburst maxsources 3", "rtcsync", "makestep 1.0 -1"} {
		if !strings.Contains(doc, "\n"+want+"\n") {
			t.Errorf("the sample chrony.conf lacks %q", want)
		}
	}
	if strings.Contains(doc, "makestep 1.0 3\n") {
		t.Error("makestep 1.0 3 only steps after boot and slews later")
	}
}
