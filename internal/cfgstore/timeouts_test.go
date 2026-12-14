// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"os"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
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
	if helper >= applyspool.DefaultTimeout || applyspool.DefaultTimeout >= closeWait || closeWait >= stop {
		t.Errorf("helper %s < spool wait %s < close wait %s < TimeoutStopSec %s does not hold", helper, applyspool.DefaultTimeout, closeWait, stop)
	}
	// the longest apply: the network (90 s), the check (30), the rules (30), two sidecars (90 each), the media and signalling restarts (90 each), and back
	// again: the rules, the sidecars and the two restarts
	if helper < 870*time.Second {
		t.Errorf("TimeoutStartSec %s does not cover the longest apply", helper)
	}
	if stop < closeWait+2*time.Minute {
		t.Errorf("TimeoutStopSec %s leaves no room for the drain and the flushes after the %s wait", stop, closeWait)
	}
}
