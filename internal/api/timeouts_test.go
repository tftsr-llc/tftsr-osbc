// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
)

// A commit's response must not be cut off before the service has given up on the helper.
func TestALongRunningResponseOutlastsTheSpoolWait(t *testing.T) {
	if longRunningWrite <= applyspool.DefaultTimeout {
		t.Errorf("write deadline %s <= the spool's wait %s", longRunningWrite, applyspool.DefaultTimeout)
	}
	if applyspool.DefaultTimeout <= 30*time.Minute {
		t.Errorf("the spool's wait %s is not longer than the helper's 30 minutes", applyspool.DefaultTimeout)
	}
}
