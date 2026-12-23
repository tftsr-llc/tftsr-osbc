// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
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

// The image's chrony takes its time from the two sources a subscription license requires, and from nothing else.
func TestTheImagesChronyConfigurationHasTheTwoRequiredSourcesAndNoOthers(t *testing.T) {
	ls := lines(t, "packaging/sbc/chrony.conf")
	for _, want := range []string{"server time.google.com iburst", "pool 2.rhel.pool.ntp.org iburst maxsources 3", "rtcsync", "makestep 1.0 -1", "port 0"} {
		if !has(ls, want) {
			t.Errorf("chrony.conf lacks %q", want)
		}
	}
	servers := 0
	for _, l := range ls {
		f := strings.Fields(l)
		switch f[0] {
		case "server", "pool", "peer":
			servers++
			if (f[0] != "server" || f[1] != "time.google.com") && (f[0] != "pool" || f[1] != "2.rhel.pool.ntp.org") {
				t.Errorf("a time source that is not one of the two: %q", l)
			}
		case "sourcedir", "confdir", "include", "keyfile", "ntsserverkey", "refclock", "allow", "dhcp":
			t.Errorf("%q can bring in or serve a time source that is not one of the two", l)
		}
		if strings.HasPrefix(l, "makestep") && l != "makestep 1.0 -1" {
			t.Errorf("%q", l)
		}
	}
	if servers != 2 {
		t.Errorf("%d source lines, want 2", servers)
	}
	cf, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"install.sh sbc ", "COPY packaging/sbc/chrony.conf /usr/share/osbc/chrony.conf\n", "install -m 0644 -o root -g root /usr/share/osbc/chrony.conf /etc/chrony.conf\n", " chronyd.service\n"} {
		if !strings.Contains(cf, want) {
			t.Errorf("the Containerfile lacks %q", want)
		}
	}
	if !has(lines(t, "packaging/sbc/chronyd-not-in-a-container.conf"), "ConditionVirtualization=!container") || !strings.Contains(cf, "chronyd.service.d/10-osbc.conf") {
		t.Error("chronyd must not start in a container: it would try to set the clock of the host")
	}
	for _, l := range strings.Split(cf, "\n") {
		if strings.Contains(l, "enable") && strings.Contains(l, "chrony-wait") {
			t.Errorf("chrony-wait waits without a limit: an SBC with no route to the Internet would not boot: %q", l)
		}
	}
	// chrony is in the set the image installs (packaging/rpms.list), and the package list the image records is made after that install
	if !has(lines(t, "packaging/rpms.list"), "sbc chrony") {
		t.Error("chrony is not in the set sbc of packaging/rpms.list")
	}
	i, j := strings.Index(cf, "install.sh sbc "), strings.Index(cf, "rpm -qa | sort > /etc/osbc-sbc-packages.txt")
	if i < 0 || j < 0 || i > j {
		t.Error("the sbc set (chrony) must be installed before the package list is written")
	}
}

// The sample in the licensing document is the file that ships.
func TestTheSampleInTheDocumentIsTheFileThatShips(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "LICENSING.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	for _, l := range []string{"server time.google.com iburst", "pool 2.rhel.pool.ntp.org iburst maxsources 3", "rtcsync", "makestep 1.0 -1"} {
		if !strings.Contains(doc, "\n"+l+"\n") || !has(lines(t, "packaging/sbc/chrony.conf"), l) {
			t.Errorf("%q is not in both", l)
		}
	}
}

// The whole shipped file is what is expected: nothing else can be added to it unnoticed.
func TestTheShippedChronyFileIsExactlyThis(t *testing.T) {
	want := []string{
		"server time.google.com iburst", "pool 2.rhel.pool.ntp.org iburst maxsources 3", "rtcsync", "makestep 1.0 -1",
		"driftfile /var/lib/chrony/drift", "logdir /var/log/chrony", "port 0", "bindcmdaddress 127.0.0.1", "bindcmdaddress ::1",
	}
	got := lines(t, "packaging/sbc/chrony.conf")
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("the configuration is not the expected one:\n%s", strings.Join(got, "\n"))
	}
}
