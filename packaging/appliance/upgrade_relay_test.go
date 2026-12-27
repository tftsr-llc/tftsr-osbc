// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import "testing"

// The upgrade asks the media relay on the loopback for sessions without a call record before it restarts it (docs/UPGRADE.md): the helper of the web
// interface reaches 127.0.0.1 for that, and no other address.
func TestTheUpgradeHelperReachesTheRelayOnTheLoopbackOnly(t *testing.T) {
	wantLines(t, "../sbc/osbc-upgrade-web.service", "IPAddressDeny=any", "IPAddressAllow=127.0.0.0/8", "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET")
}
