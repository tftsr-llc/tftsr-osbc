// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"
)

// The SBC under test has the memory the shipped one has: with less, a test of many calls tests a smaller SBC than the one delivered.
func TestTheTestSBCRunsWithTheShippedSharedMemory(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.kamcmd("core.shmmem"); !strings.Contains(got, "total: 268435456") {
		t.Errorf("%s", got)
	}
}
