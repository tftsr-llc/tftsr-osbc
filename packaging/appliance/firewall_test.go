// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"strings"
	"testing"
)

// The firewall unit runs nft, whose file is labelled iptables_exec_t: the image is SELinux enforcing, and with NoNewPrivileges the kernel refuses the
// transition into the nft domain (nnp_transition, then execute_no_trans), so the unit fails with status 203 and a configuration with interfaces is never
// applied (found on the lab pair, 2026-12-21). The unit keeps its other limits: only CAP_NET_ADMIN, a read-only system, no devices, no other address family
// than netlink and unix sockets.
func TestTheFirewallUnitCanRunNftOnAnEnforcingImage(t *testing.T) {
	text := readFile(t, "../sbc/osbc-firewall.service")
	u := unitLines(text)
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "NoNewPrivileges=yes") {
			t.Fatal("NoNewPrivileges=yes keeps nft from changing into its SELinux domain: the unit cannot start")
		}
	}
	for _, want := range []string{"CapabilityBoundingSet=CAP_NET_ADMIN", "ProtectSystem=strict", "PrivateDevices=yes", "RestrictAddressFamilies=AF_NETLINK AF_UNIX", "MemoryDenyWriteExecute=yes"} {
		if !u[want] {
			t.Errorf("the unit lost %q", want)
		}
	}
}
