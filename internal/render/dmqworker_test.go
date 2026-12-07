// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// Kamailio's DMQ workers sleep on a lock that another process releases to wake them. That is not allowed for a pthread mutex, which is
// what the aarch64 build locks with, and a worker then aborts and takes the whole service down. With worker_usleep they poll instead.
func TestTheReplicationWorkersOfAPairDoNotSleepOnALock(t *testing.T) {
	c, _ := haPairConfig()
	e := license.Free()
	e.Features = append(e.Features, license.FeatureHA, license.FeatureNENA)
	f, err := KamailioWith(c, e, Runtime{SessionPassword: strings.Repeat("a", 64)})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f["kamailio.cfg"], "\nmodparam(\"dmq\", \"worker_usleep\", 1000)\n") {
		t.Error("the replication workers sleep on a lock")
	}
}
