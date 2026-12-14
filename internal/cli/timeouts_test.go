// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
)

// A commit answers only when the apply has: a client that gives up first leaves the operator not knowing what happened.
func TestTheClientWaitsLongerThanTheServiceWaitsForAnApply(t *testing.T) {
	if requestTimeout <= applyspool.DefaultTimeout {
		t.Errorf("request timeout %s <= the service's wait %s", requestTimeout, applyspool.DefaultTimeout)
	}
}
