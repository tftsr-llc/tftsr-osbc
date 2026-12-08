// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The listing the reaper works from holds every session the port range can carry, with Call-IDs of the longest kind.
func TestTheSessionListingHoldsAsManyAsThePortsCarry(t *testing.T) {
	calls := (config.MediaPortMax - config.MediaPortMin + 1) / 4
	if listLimit < calls {
		t.Errorf("at most %d sessions are listed, the ports carry %d", listLimit, calls)
	}
	if maxAnswer < calls*(1024+8) {
		t.Errorf("an answer of at most %d bytes", maxAnswer)
	}
}
