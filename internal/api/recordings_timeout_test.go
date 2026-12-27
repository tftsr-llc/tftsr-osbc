// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
)

// A request to record a call may take the whole start limit, and the recording client's margin over it: the answer must still be written.
func TestARecordingStartIsAnsweredWithinTheWriteLimit(t *testing.T) {
	if writeTimeout <= siprec.StartLimit+5*time.Second {
		t.Errorf("write timeout %s <= the recording client's wait %s", writeTimeout, siprec.StartLimit+5*time.Second)
	}
}
