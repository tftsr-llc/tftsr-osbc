// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"strings"
	"testing"
)

// twoFamilies is valid() with a second signaling address of the other family and a trunk that uses it.
func twoFamilies() Config {
	c := valid()
	c.Trunks[1].Host = "203.0.113.9" // with listeners of both families a trunk is an IP address
	c.Listen.Addresses = []string{"2001:db8::10"}
	c.Trunks = append(c.Trunks, Trunk{Name: "v6", Host: "2001:db8:99::1", Port: 5060, Transport: "udp", LocalAddress: "2001:db8::10"})
	c.Routes = append(c.Routes, Route{Name: "v6", Prefix: "44", Trunk: "v6"})
	return c
}

func TestSeveralListenAddressesAndATrunkPerAddressAreAccepted(t *testing.T) {
	if err := twoFamilies().Validate(); err != nil {
		t.Fatal(err)
	}
	// the family of a trunk is that of the address it sends from, so one SBC serves IPv4 and IPv6 trunks
	c := twoFamilies()
	c.Trunks[0].LocalAddress = "192.0.2.10"
	if err := c.Validate(); err != nil {
		t.Fatalf("an explicit local address that is the primary one: %v", err)
	}
	if got := c.Trunks[2].Local(c.Listen); got != "2001:db8::10" {
		t.Errorf("%q", got)
	}
	if got := c.Trunks[0].Local(c.Listen); got != "192.0.2.10" {
		t.Errorf("a trunk with no local address sends from the primary one: %q", got)
	}
	if got := c.Listen.All(); len(got) != 2 || got[0] != "192.0.2.10" || got[1] != "2001:db8::10" {
		t.Errorf("%v", got)
	}
}

func TestAListenAddressOrALocalAddressThatIsNotRightIsRefused(t *testing.T) {
	cases := map[string]func(*Config){
		"an address twice":                      func(c *Config) { c.Listen.Addresses = []string{"2001:db8::10", "2001:db8::10"} },
		"the primary again":                     func(c *Config) { c.Listen.Addresses = []string{"192.0.2.10"} },
		"the primary again in another spelling": func(c *Config) { c.Listen.Addresses = []string{"2001:db8::10", "2001:0db8:0:0:0:0:0:10"} },
		"not an address":                        func(c *Config) { c.Listen.Addresses = []string{"example.org"} },
		"a wildcard":                            func(c *Config) { c.Listen.Addresses = []string{"0.0.0.0"} },
		"too many": func(c *Config) {
			c.Listen.Addresses = []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8"}
		},
		"a local address that is not a listener": func(c *Config) { c.Trunks[2].LocalAddress = "2001:db8::99" },
		"a local address that is a host name":    func(c *Config) { c.Trunks[2].LocalAddress = "sbc.example.org" },
		"a v6 trunk sent from a v4 address":      func(c *Config) { c.Trunks[2].LocalAddress = "192.0.2.10" },
		"a v4 trunk sent from a v6 address":      func(c *Config) { c.Trunks[0].LocalAddress = "2001:db8::10" },
		"a trunk source of the other family":     func(c *Config) { c.Trunks[2].Sources = []string{"203.0.113.9"} },
		"an alternate of the other family": func(c *Config) {
			c.Trunks[2].Alternates = []Alternate{{Host: "203.0.113.9", Port: 5060}}
		},
		"an alternate that is another listener": func(c *Config) {
			c.Trunks[2].Alternates = []Alternate{{Host: "2001:db8::10", Port: 5060}}
		},
		"an alternate that is the primary listener": func(c *Config) {
			c.Trunks[0].Alternates = []Alternate{{Host: "192.0.2.10", Port: 5060}}
		},
	}
	for name, f := range cases {
		c := twoFamilies()
		f(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTheAllowedSourcesNeedAListenerOfTheirFamily(t *testing.T) {
	c := twoFamilies()
	c.Security.AllowedSources = []string{"198.51.100.0/24", "2001:db8:5::/48"}
	if err := c.Validate(); err != nil {
		t.Fatalf("both families, with listeners of both: %v", err)
	}
	c = valid() // one IPv4 listener
	c.Security.AllowedSources = []string{"2001:db8:5::/48"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "listener") {
		t.Errorf("an IPv6 source with no IPv6 listener: %v", err)
	}
}

func TestEveryListenAddressMustBeOnALinkThatCarriesSignaling(t *testing.T) {
	c := withNICs()                  // the service link has 192.0.2.10, 192.0.2.11 and 2001:db8::11
	c.Trunks[1].Host = "203.0.113.9" // with listeners of both families a trunk is an IP address
	c.Listen.Addresses = []string{"2001:db8::11"}
	if err := c.Validate(); err != nil {
		t.Fatalf("an address of the service link: %v", err)
	}
	c.Listen.Addresses = []string{"10.0.0.5"} // the management address
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "signaling") {
		t.Errorf("a listener on the management link: %v", err)
	}
	c.Listen.Addresses = []string{"172.16.0.1"} // the HA link
	if err := c.Validate(); err == nil {
		t.Error("a listener on the HA link")
	}
}

func TestTheReviewOfSlice4aValidation(t *testing.T) {
	cases := map[string]func(*Config){
		"a host name trunk with listeners of both families": func(c *Config) {
			c.Trunks[1] = Trunk{Name: "pbx", Host: "pbx.example.com", Port: 5060, Transport: "udp"}
		},
		"a trunk whose host is a listener": func(c *Config) {
			c.Trunks[0].Host, c.Trunks[0].Port = "192.0.2.10", 5060
		},
		"a trunk with a source that is a listener": func(c *Config) {
			c.Trunks[0].Sources = []string{"192.0.2.10"}
		},
		"a link-local listen address": func(c *Config) { c.Listen.Addresses = []string{"fe80::1"} },
		"media addresses of one family only, listeners of two": func(c *Config) {
			c.RTPEngine.MediaAddresses = []string{"192.0.2.11"}
		},
	}
	for name, f := range cases {
		c := twoFamilies()
		c.Trunks = c.Trunks[:3]
		f(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestATrunkMustBeOnTheNetworkOfItsLinkOrBehindItsGatewayOrTheLinkTheDefaultRoute(t *testing.T) {
	c := withNICs() // the service link 192.0.2.0/24 has the gateway 192.0.2.1 and the default route
	c.Trunks = []Trunk{{Name: "far", Host: "203.0.113.5", Port: 5060, Transport: "udp"}}
	c.Routes = []Route{{Name: "r", Prefix: "1", Trunk: "far"}}
	c.Interfaces[4].DefaultRoute = false
	c.Interfaces[2].DefaultRoute = true // the default route is the management link's: the service link reaches the trunk by its own gateway and table
	if err := c.Validate(); err != nil {
		t.Fatalf("a trunk behind the gateway of its link: %v", err)
	}
	// an IPv6 trunk behind a link that has no IPv6 gateway
	c.Listen.Addresses = []string{"2001:db8::11"}
	c.Trunks = []Trunk{{Name: "far", Host: "203.0.113.5", Port: 5060, Transport: "udp"}, {Name: "far6", Host: "2001:db8:99::1", Port: 5060, Transport: "udp", LocalAddress: "2001:db8::11"}}
	c.Routes = []Route{{Name: "r", Prefix: "1", Trunk: "far"}, {Name: "r6", Prefix: "44", Trunk: "far6"}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "gateway") {
		t.Fatalf("an IPv6 trunk beyond a link with no IPv6 gateway: %v", err)
	}
	c.Interfaces[4].Gateway6 = "2001:db8::1"
	if err := c.Validate(); err != nil {
		t.Fatalf("with the IPv6 gateway: %v", err)
	}
	// a link with no gateway and not the default route reaches its own network only
	c.Interfaces[4].Gateway, c.Interfaces[4].Gateway6 = "", ""
	c.Listen.Addresses = nil
	c.Trunks = c.Trunks[:1]
	c.Routes = c.Routes[:1]
	if err := c.Validate(); err == nil {
		t.Fatal("a trunk beyond a link that has no gateway and not the default route")
	}
}

func TestWithSeveralListenAddressesAHostNameTrunkNeedsItsSources(t *testing.T) {
	c := valid()
	c.Listen.Addresses = []string{"192.0.2.12"} // one family, two addresses: a name is allowed, but what it resolves to is trusted on every listener unless it has sources
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "sources") {
		t.Fatalf("a host name trunk with no sources and two listeners: %v", err)
	}
	c.Trunks[1].Sources = []string{"203.0.113.50"}
	if err := c.Validate(); err != nil {
		t.Fatalf("with its sources: %v", err)
	}
}

func TestADefaultRouteOfOneFamilyDoesNotReachATrunkOfTheOther(t *testing.T) {
	c := withNICs() // the service link has IPv4 and IPv6 addresses, the default route and an IPv4 gateway only
	c.Trunks[1].Host = "203.0.113.9"
	c.Listen.Addresses = []string{"2001:db8::11"}
	c.Trunks = append(c.Trunks, Trunk{Name: "v6", Host: "2001:db8:99::1", Port: 5060, Transport: "udp", LocalAddress: "2001:db8::11"})
	c.Routes = append(c.Routes, Route{Name: "v6", Prefix: "44", Trunk: "v6"})
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "gateway") {
		t.Fatalf("an IPv6 trunk beyond a link with the default route but no IPv6 gateway: %v", err)
	}
	c.Interfaces[4].Gateway6 = "2001:db8::1"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}
