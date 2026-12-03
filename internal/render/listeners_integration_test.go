// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// An SBC with two listen addresses: each trunk is called from the address of its own. (The second address is on the loopback, which every container has.)
func TestEachTrunkIsCalledFromTheAddressItNames(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		c.Listen.Addresses = []string{"127.0.0.2"}
		c.Trunks = []config.Trunk{
			{Name: "carrier-a", Host: c.Listen.Address, Port: 5080, Transport: "udp"},
			{Name: "carrier-b", Host: c.Listen.Address, Port: 5080, Transport: "udp", LocalAddress: "127.0.0.2"},
		}
		c.Routes = []config.Route{{Name: "one", Prefix: "1", Trunk: "carrier-a"}, {Name: "two", Prefix: "2", Trunk: "carrier-b"}}
	}, nil)
	a, b := s.probe("via-1"), s.probe("via-2")
	if !strings.Contains(a, "SIP/2.0/UDP "+s.ip+";") || !strings.Contains(a, "from="+s.ip+":") {
		t.Errorf("the trunk that names no address is called from the primary one (%s): %s", s.ip, a)
	}
	if !strings.Contains(b, "SIP/2.0/UDP 127.0.0.2;") || !strings.Contains(b, "from=127.0.0.2:") {
		t.Errorf("the trunk with local_address 127.0.0.2 is not called from it: %s", b)
	}
}

// A whole call through a trunk that sends from the second address: the ACK and the BYE follow the dialog's sockets, and the media is anchored as ever.
func TestACallThroughATrunkOfTheSecondAddressCompletes(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		c.Listen.Addresses = []string{"127.0.0.2"}
		c.Trunks = []config.Trunk{{Name: "carrier-a", Host: c.Listen.Address, Port: 5080, Transport: "udp", LocalAddress: "127.0.0.2"}}
	}, nil)
	if got := s.probe("normal-call"); got != "OK" {
		t.Fatalf("a call through a trunk that sends from 127.0.0.2: %s", got)
	}
	if n := s.callSlots(); n != 0 {
		t.Errorf("the call left %d slots", n)
	}
}

func TestAConfigurationWithSeveralListenAddressesPassesKamailiosCheck(t *testing.T) {
	c := twoAddresses()
	checkWithKamailio(t, mustRender(t, c))
	c.Trunks[2].Alternates = []config.Alternate{{Host: "2001:db8:99::2", Port: 5060}} // the probe of an address of a trunk with alternates
	checkWithKamailio(t, mustRender(t, c))
	c = withTLS()
	c.Trunks[1].Host = "198.51.100.9" // with listeners of both families a trunk is an IP address
	c.Listen.Addresses = []string{"2001:db8::10"}
	checkWithKamailio(t, mustRender(t, c))
}
