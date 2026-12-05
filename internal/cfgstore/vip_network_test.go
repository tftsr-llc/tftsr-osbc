// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func pairConfig() config.Config {
	return config.Config{
		Interfaces: []config.Interface{
			{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
			{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{"192.0.2.10/24"}, Gateway: "192.0.2.1"},
		},
		HA: &config.HA{VIPs: []string{"192.0.2.20/24"}},
	}
}

// The virtual addresses are in what the host's network is made of (a routing rule), so a change of them is a change of the network.
func TestAChangeOfTheVirtualAddressesIsAChangeOfTheNetwork(t *testing.T) {
	a, b := pairConfig(), pairConfig()
	if !sameInterfaces(a, b) {
		t.Fatal("the same")
	}
	b.HA = &config.HA{VIPs: []string{"192.0.2.21/24"}}
	if sameInterfaces(a, b) {
		t.Error("another virtual address is the same network")
	}
	b.HA = nil
	if sameInterfaces(a, b) {
		t.Error("no pair is the same network as a pair")
	}
	// a virtual address that is on no link changes nothing of the network
	b.HA = &config.HA{VIPs: []string{"203.0.113.9/24"}}
	c := pairConfig()
	c.HA = nil
	if !sameInterfaces(b, c) {
		t.Error("an address on no link")
	}
	if got := pairConfig().NetworkLinks()[1].VirtualOnLink(); len(got) != 1 || got[0] != "192.0.2.20" {
		t.Errorf("%v", got)
	}
}

// A virtual address that renders nothing in the host's network is not a change of it (a link with no gateway has no table, so no rule).
func TestAVirtualAddressThatRendersNothingIsNotAChangeOfTheNetwork(t *testing.T) {
	a, b := pairConfig(), pairConfig()
	for _, c := range []*config.Config{&a, &b} {
		c.Interfaces[1].Gateway = ""
	}
	b.HA = &config.HA{VIPs: []string{"192.0.2.21/24"}}
	if !sameInterfaces(a, b) {
		t.Error("a virtual address of a link with no table of its own changed the network")
	}
}
