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

// systemd refuses to start a unit from a socket, a timer or a path that is queued to stop, and every unit with the default dependencies is queued when a
// shutdown is: what must work while the wait goes on has none.
func TestWhatMustWorkDuringTheWaitIsNotQueuedToStop(t *testing.T) {
	for _, f := range []string{"../sbc/osbc-console.socket", "../sbc/osbc-console@.service", "../sbc/osbc-sigstatus.timer", "../sbc/osbc-sigstatus.service",
		"../sbc/osbc-maint.path", "../sbc/osbc-maint.service", "../sbc/osbc-reaper.timer", "../sbc/osbc-reaper.service"} {
		wantLines(t, f, "DefaultDependencies=no")
		if after := words(t, f, "After"); !after["sysinit.target"] {
			t.Errorf("%s is not after sysinit.target", f)
		}
		if words(t, f, "Conflicts")["shutdown.target"] {
			t.Errorf("%s conflicts with a shutdown", f)
		}
	}
	for _, f := range []string{"../sbc/osbc-console.socket", "../sbc/osbc-console@.service"} {
		if !words(t, f, "Before")["shutdown.target"] {
			t.Errorf("%s is not ordered before shutdown.target", f)
		}
	}
	after := words(t, "../sbc/osbc-quiesce.service", "After")
	for _, u := range []string{"osbc-maint.path", "osbc-sigstatus.timer", "osbc-reaper.timer"} {
		if !after[u] {
			t.Errorf("%s would be stopped while calls are waited for", u)
		}
	}
}

func TestARefusalThatIsLeftIsTidiedByATimer(t *testing.T) {
	wantLines(t, "../sbc/osbc-shutdown-tidy.service", "Type=oneshot", "ExecStart=/usr/sbin/osbc-maint shutdown-tidy", "ConditionPathExists=/run/osbc-shutdown/refusing")
	wantLines(t, "../sbc/osbc-shutdown-tidy.timer", "OnCalendar=minutely", "WantedBy=timers.target")
	list := readFile(t, "../osbc/files.list")
	for _, f := range []string{"osbc-shutdown-tidy.service", "osbc-shutdown-tidy.timer"} {
		if !strings.Contains(list, "packaging/sbc/"+f+" /usr/lib/systemd/system/"+f) {
			t.Errorf("%s is not in the package", f)
		}
	}
	if !strings.Contains(readFile(t, "../osbc/units-enabled"), "\nosbc-shutdown-tidy.timer\n") {
		t.Error("the timer is not enabled")
	}
	wantLines(t, "../sbc/osbc-tmpfiles.conf", "d /run/osbc-shutdown 0755 root root -")
	if !strings.Contains(readFile(t, "../sbc/osbc-maint.service"), "-/run/osbc-shutdown") {
		t.Error("a resume of the maintenance helper cannot tell a wait")
	}
}
