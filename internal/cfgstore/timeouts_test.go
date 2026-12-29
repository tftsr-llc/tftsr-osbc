// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"os"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

func unitSeconds(t *testing.T, file, key string) time.Duration {
	t.Helper()
	b, err := os.ReadFile(file) //nolint:gosec // a path of this repository
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^` + key + `=(\d+)$`).FindSubmatch(b)
	if m == nil {
		t.Fatalf("%s has no %s=<seconds>", file, key)
	}
	n, _ := strconv.Atoi(string(m[1]))
	return time.Duration(n) * time.Second
}

// The waits of one apply nest: the helper's own limit, the wait of the service for its answer, the wait of a stop for a change being
// applied, and the limit of systemd on that stop. A shorter outer wait gives up while the inner one still works.
func TestTheWaitsOfAnApplyNest(t *testing.T) {
	helper := unitSeconds(t, "../../packaging/sbc/osbc-apply.service", "TimeoutStartSec")
	stop := unitSeconds(t, "../../packaging/sbc/osbc-api.service", "TimeoutStopSec")
	var sidecar time.Duration
	for _, s := range []string{"lost", "msrp", "siprec", "i3log"} {
		sidecar = max(sidecar, unitSeconds(t, "../../packaging/sbc/osbc-"+s+"-setup.service", "TimeoutStartSec"))
	}
	if helper >= applyspool.DefaultTimeout || applyspool.DefaultTimeout >= closeWait || closeWait >= stop {
		t.Errorf("helper %s < spool wait %s < close wait %s < TimeoutStopSec %s does not hold", helper, applyspool.DefaultTimeout, closeWait, stop)
	}
	// the longest apply: the network, the check, the question whether the relay runs, the agent, and twice, forward and back again: the rules, the four sidecars (the
	// limit of their units) and the two restarts
	// before the way forward, the look for ringing 911 calls, twice
	longest := 2*guardTimeout + restartTimeout + checkTimeout + mediaProbeTimeout + snmpSetupTimeout + 2*(checkTimeout+4*sidecar+restartTimeout+signallingRestartTimeout)
	if helper < longest {
		t.Errorf("TimeoutStartSec %s does not cover the longest apply, %s", helper, longest)
	}
	if wait := keepcalls.LongestWait + 90*time.Second; signallingRestartTimeout < wait { // the wait before the stop, and the start of a unit (systemd's default)
		t.Errorf("a restart may take %s, and is given %s", wait, signallingRestartTimeout)
	}
	for _, name := range []string{"guard", "settle"} {
		if unit := unitSeconds(t, "../../packaging/sbc/osbc-restart-"+name+".service", "TimeoutStartSec"); unit < keepcalls.LongestWait+20*time.Second || guardTimeout <= unit {
			t.Errorf("the %s look for ringing calls: unit %s, the helper waits %s, the wait is %s", name, unit, guardTimeout, keepcalls.LongestWait)
		}
	}
	if stop := unitSeconds(t, "../../packaging/sbc/osbc-hardening.conf", "TimeoutStopSec"); stop < keepcalls.LongestWait+10*time.Second {
		t.Errorf("TimeoutStopSec=%s of the signalling service cuts its wait of %s", stop, keepcalls.LongestWait)
	}
	if stop < closeWait+2*time.Minute {
		t.Errorf("TimeoutStopSec %s leaves no room for the drain and the flushes after the %s wait", stop, closeWait)
	}
}
