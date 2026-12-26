// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/shutdown"
)

func words(t *testing.T, path, key string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for line := range unitLines(readFile(t, path)) {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			for _, w := range strings.Fields(v) {
				out[w] = true
			}
		}
	}
	return out
}

func seconds(t *testing.T, path, key string) time.Duration {
	t.Helper()
	for w := range words(t, path, key) {
		n, err := strconv.Atoi(strings.TrimSuffix(w, "s"))
		if err != nil {
			t.Fatalf("%s: %s=%s is not in seconds", path, key, w)
		}
		return time.Duration(n) * time.Second
	}
	t.Fatalf("%s lacks %s", path, key)
	return 0
}

// The wait is the stop of a unit: what is ordered before it at the start is stopped only after it, so the calls, the audio and whoever watches go on.
func TestTheShutdownWaitStopsBeforeEverythingACallNeeds(t *testing.T) {
	const unit = "../sbc/osbc-quiesce.service"
	wantLines(t, unit, "Type=oneshot", "RemainAfterExit=yes", "ExecStop=/usr/sbin/osbc-maint shutdown-wait -stopping", "StandardOutput=journal+console", "WantedBy=multi-user.target")
	after := words(t, unit, "After")
	for _, u := range []string{"kamailio.service", "rtpengine.service", "valkey.service", "osbc-ha.service", "osbc-firewall.service", "osbc-hostnet-boot.service",
		"NetworkManager.service", "dbus.service", "systemd-user-sessions.service", "sshd.service", "getty.target", "osbc-console.socket", "osbc-api.service",
		"osbc-sigstatus.timer", "osbc-msrp.service", "osbc-siprec.service", "osbc-lost.service"} {
		if !after[u] {
			t.Errorf("%s would be stopped while calls are waited for", u)
		}
	}
	if got := seconds(t, unit, "TimeoutStopSec"); got <= shutdown.MaxWait+time.Minute {
		t.Errorf("systemd would cut the longest wait: %s", got)
	}
	if !strings.Contains(readFile(t, "../osbc/units-enabled"), "\nosbc-quiesce.service\n") {
		t.Error("the unit is not enabled")
	}
}

// reboot.target and poweroff.target force the machine down after 30 minutes by default: less than the longest wait and the stops behind it.
func TestTheTargetsOfAShutdownAllowForTheWait(t *testing.T) {
	list := readFile(t, "../osbc/files.list")
	for _, target := range []string{"reboot", "poweroff", "halt", "kexec"} {
		if !strings.Contains(list, "packaging/sbc/osbc-shutdown-target.conf /usr/lib/systemd/system/"+target+".target.d/50-osbc.conf") {
			t.Errorf("%s.target keeps its limit", target)
		}
	}
	got := seconds(t, "../sbc/osbc-shutdown-target.conf", "JobTimeoutSec")
	if least := shutdown.MaxWait + seconds(t, "../sbc/osbc-api.service", "TimeoutStopSec") + seconds(t, "../sbc/osbc-ha.service", "TimeoutStopSec") + 10*time.Minute; got < least {
		t.Errorf("%s is less than %s", got, least)
	}
	if !strings.Contains(list, "packaging/sbc/osbc-quiesce.service /usr/lib/systemd/system/osbc-quiesce.service") ||
		!strings.Contains(list, "packaging/sbc/osbc-session-scope.conf /usr/lib/systemd/system/session-.scope.d/50-osbc.conf") {
		t.Error("the package lacks a unit file")
	}
}

// The HA service stops, and so hands over, while the signalling service, the relay and the session database still run.
func TestTheHandOverIsMadeBeforeTheServicesStop(t *testing.T) {
	after := words(t, "../sbc/osbc-ha.service", "After")
	for _, u := range []string{"kamailio.service", "rtpengine.service", "valkey.service"} {
		if !after[u] {
			t.Errorf("osbc-ha is not ordered after %s", u)
		}
	}
}

// The person who is logged in keeps the login while the wait goes on, and a forced command can be given from a new one.
func TestAPersonCanWatchAndForceWhileItWaits(t *testing.T) {
	wantLines(t, "../sbc/osbc-session-scope.conf", "Before=osbc-quiesce.service")
	// a unit that conflicts with shutdown.target cannot be started once the shutdown is queued
	wantLines(t, "../sbc/osbc-console@.service", "DefaultDependencies=no", "After=sysinit.target basic.target", "Slice=system.slice")
	wantLines(t, "../sbc/osbc-sigstatus.service", "DefaultDependencies=no")
}
