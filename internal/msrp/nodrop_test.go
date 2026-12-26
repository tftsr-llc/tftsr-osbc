// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"testing"
	"time"
)

// The text of an answered call is part of the call: a quiet one is not ended by time (only a BYE or a person ends a call).
func TestAQuietTextSessionIsNotEndedByTime(t *testing.T) {
	if DefaultConfig.IdleTimeout < 10*365*24*time.Hour {
		t.Errorf("a quiet session is ended after %s", DefaultConfig.IdleTimeout)
	}
}
