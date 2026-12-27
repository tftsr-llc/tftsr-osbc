// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// The root helper reaches the relay's control port and nothing more than it needs for that: the relay's configuration is owned by root and read as its
// owner, so no group of the relay; no address but 127.0.0.1, and it can listen on nothing.
func TestTheMaintenanceHelperHasNoMoreThanItNeedsForARelease(t *testing.T) {
	wantLines(t, "../sbc/osbc-maint.service", "SupplementaryGroups=osbc kamailio", "IPAddressDeny=any", "IPAddressAllow=127.0.0.0/8",
		"RestrictNetworkInterfaces=lo", "SocketBindDeny=any", "RestrictAddressFamilies=AF_UNIX AF_INET", "CapabilityBoundingSet=")
	b, err := os.ReadFile("../sbc/osbc-maint.service")
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(strings.Split(string(b), "\n"), func(l string) bool {
		return strings.HasPrefix(l, "SupplementaryGroups=") && strings.Contains(l, "rtpengine")
	}) {
		t.Error("the helper is in the relay's group")
	}
}
