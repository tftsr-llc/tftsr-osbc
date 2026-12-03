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
		// the caller's INVITE comes in on the primary address (the probe sends there): it is trusted as an allowed source, and the trunk's own messages
		// come in on the trunk's local address
		c.Security.AllowedSources = []string{c.Listen.Address}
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

// A trunk's source is trusted on the address of the trunk's own link: the same INVITE from the trunk's address is routed when it comes in on the trunk's local
// address and refused on another listener.
func TestATrunkSourceIsTrustedOnItsOwnListenerOnly(t *testing.T) {
	cfgFor := func(local func(*config.Config) string) func(*config.Config) {
		return func(c *config.Config) {
			c.Listen.Addresses = []string{"127.0.0.2"}
			c.Trunks = []config.Trunk{{Name: "carrier-a", Host: c.Listen.Address, Port: 5080, Transport: "udp", LocalAddress: local(c)}}
		}
	}
	// the probe sends to the primary address, from the trunk's own address: with the trunk's local address there it is the trunk
	own := startSBCConfig(t, cfgFor(func(c *config.Config) string { return c.Listen.Address }), nil)
	if got := own.probe("via-1"); !strings.Contains(got, "via=") {
		t.Errorf("a trunk's source on the trunk's own address: %s", got)
	}
	other := startSBCConfig(t, cfgFor(func(*config.Config) string { return "127.0.0.2" }), nil)
	if got := other.probe("via-1"); strings.Contains(got, "via=") {
		t.Errorf("a trunk's source on another listener must not be trusted: %s", got)
	}
}

// Named realms: two media addresses of one family are interfaces of the relay with names, and each side of a call is given the media address of its own realm.
func TestEachSideOfACallIsGivenTheMediaAddressOfItsRealm(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		c.RTPEngine.MediaAddresses = []string{"127.0.0.1", "127.0.0.2"} // not the container's own address, which the probe takes for one that was not rewritten
		c.Trunks = []config.Trunk{{Name: "carrier-a", Host: c.Listen.Address, Port: 5080, Transport: "udp", MediaAddress: "127.0.0.2"}}
	}, nil)
	conf, err := s.exec("sh", "-c", "grep -h '^interface' /work/rtpengine.conf")
	if err != nil || !strings.Contains(conf, "m0/127.0.0.1;m1/127.0.0.2") {
		t.Fatalf("the relay's interfaces: %v %q", err, conf)
	}
	got := s.probe("call-media")
	// the caller (realm m0: the first media address of its family) is given 127.0.0.1, the trunk (media_address 127.0.0.2) is given 127.0.0.2
	if !strings.Contains(got, "trunk_c=127.0.0.2") || !strings.Contains(got, "caller_c=127.0.0.1") {
		t.Fatalf("the media address each side was given: %s", got)
	}
	if n := s.callSlots(); n != 0 {
		t.Errorf("the call left %d slots", n)
	}
}
