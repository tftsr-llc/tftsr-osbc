// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
)

// withNICs is the valid configuration with network interfaces that carry its addresses: a management bond, a service VLAN with the SIP and media
// addresses of valid(), and an HA NIC.
func withNICs() Config {
	c := valid()
	c.Interfaces = []Interface{
		{Name: "eno1", Kind: "ethernet"},
		{Name: "eno2", Kind: "ethernet"},
		{Name: "bond0", Kind: "bond", Members: []string{"eno1", "eno2"}, BondMode: "802.3ad", Role: "management", Addresses: []string{"10.0.0.5/24"}, Gateway: "10.0.0.1", AllowedSources: []string{"10.0.0.0/24"}},
		{Name: "eno3", Kind: "ethernet"},
		{Name: "eno3.100", Kind: "vlan", Parent: "eno3", VLANID: 100, Role: "service", Carries: []string{"signaling", "media"},
			Addresses: []string{"192.0.2.10/24", "192.0.2.11/24", "2001:db8::11/64"}, Gateway: "192.0.2.1", DefaultRoute: true, MTU: 1500},
		{Name: "eno4", Kind: "ethernet", Role: "ha", Addresses: []string{"172.16.0.1/30"}},
	}
	return c
}

func TestAnInterfaceLayoutThatFollowsTheRulesIsAccepted(t *testing.T) {
	if err := withNICs().Validate(); err != nil {
		t.Fatal(err)
	}
	c := withNICs()
	c.Interfaces = nil // without interfaces the configuration is what it was: no role is checked
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	// two service NICs, one for the signaling and one for the media, and no HA NIC
	c = withNICs()
	c.Interfaces = []Interface{
		{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
		{Name: "eno2", Kind: "ethernet", Role: "service", Carries: []string{"signaling"}, Addresses: []string{"192.0.2.10/24"}, Gateway: "192.0.2.1", DefaultRoute: true},
		{Name: "eno3", Kind: "ethernet", Role: "service", Carries: []string{"media"}, Addresses: []string{"198.51.100.11/24", "2001:db8::11/64"}, Gateway: "198.51.100.1"}, // the media NIC reaches the carriers by its own gateway
	}
	c.Listen.Address = "192.0.2.10"
	c.RTPEngine.MediaAddresses = []string{"198.51.100.11", "2001:db8::11"}
	if err := c.Validate(); err != nil {
		t.Fatalf("separate signaling and media NICs: %v", err)
	}
}

func TestAnInterfaceLayoutThatBreaksARuleIsRefused(t *testing.T) {
	cases := map[string]func(*Config){
		"no management NIC": func(c *Config) {
			c.Interfaces[2].Role = ""
			c.Interfaces[2].Addresses = nil
			c.Interfaces[2].Gateway = ""
		},
		"two management NICs":        func(c *Config) { c.Interfaces[5].Role = "management" },
		"two HA NICs":                func(c *Config) { c.Interfaces[3].Role, c.Interfaces[3].Addresses = "ha", []string{"172.16.1.1/30"} },
		"no service NIC":             func(c *Config) { c.Interfaces[4].Role = "ha" },
		"unknown role":               func(c *Config) { c.Interfaces[5].Role = "backup" },
		"unknown kind":               func(c *Config) { c.Interfaces[0].Kind = "wifi" },
		"duplicate name":             func(c *Config) { c.Interfaces[1].Name = "eno1" },
		"name too long for a device": func(c *Config) { c.Interfaces[0].Name = "abcdefghijklmnop" },
		"name with a slash":          func(c *Config) { c.Interfaces[0].Name = "en/o1" },
		"name with a space":          func(c *Config) { c.Interfaces[0].Name = "en o1" },
		"vlan without a parent":      func(c *Config) { c.Interfaces[4].Parent = "" },
		"vlan on a missing parent":   func(c *Config) { c.Interfaces[4].Parent = "eno9" },
		"vlan id zero":               func(c *Config) { c.Interfaces[4].VLANID = 0 },
		"vlan id too big":            func(c *Config) { c.Interfaces[4].VLANID = 4095 },
		"vlan on a vlan": func(c *Config) {
			c.Interfaces = append(c.Interfaces, Interface{Name: "v2", Kind: "vlan", Parent: "eno3.100", VLANID: 7})
		},
		"vlan with members":        func(c *Config) { c.Interfaces[4].Members = []string{"eno3"} },
		"ethernet with a vlan id":  func(c *Config) { c.Interfaces[0].VLANID = 5 },
		"ethernet with a parent":   func(c *Config) { c.Interfaces[0].Parent = "eno2" },
		"bond without members":     func(c *Config) { c.Interfaces[2].Members = nil },
		"bond member missing":      func(c *Config) { c.Interfaces[2].Members = []string{"eno1", "eno9"} },
		"bond member listed twice": func(c *Config) { c.Interfaces[2].Members = []string{"eno1", "eno1"} },
		"bond member of two bonds": func(c *Config) {
			c.Interfaces = append(c.Interfaces, Interface{Name: "bond1", Kind: "bond", Members: []string{"eno1"}, Role: "service", Addresses: []string{"198.51.100.1/24"}})
		},
		"bond of a vlan":      func(c *Config) { c.Interfaces[2].Members = []string{"eno1", "eno3.100"} },
		"bond mode unknown":   func(c *Config) { c.Interfaces[2].BondMode = "broadcast" },
		"mode on an ethernet": func(c *Config) { c.Interfaces[0].BondMode = "802.3ad" },
		"member with a role": func(c *Config) {
			c.Interfaces[0].Role, c.Interfaces[0].Addresses = "service", []string{"198.51.100.1/24"}
		},
		"member of a bond and a vlan": func(c *Config) { c.Interfaces[4].Parent = "eno1" },
		"parent of a vlan with an IP": func(c *Config) {
			c.Interfaces[3].Role, c.Interfaces[3].Addresses = "service", []string{"198.51.100.1/24"}
		},
		"role without an address":       func(c *Config) { c.Interfaces[5].Addresses = nil },
		"address without a role":        func(c *Config) { c.Interfaces[0].Addresses = []string{"203.0.113.9/24"} },
		"address without a prefix":      func(c *Config) { c.Interfaces[5].Addresses = []string{"172.16.0.1"} },
		"address junk":                  func(c *Config) { c.Interfaces[5].Addresses = []string{"172.16.0.1/33"} },
		"loopback address":              func(c *Config) { c.Interfaces[5].Addresses = []string{"127.0.0.1/8"} },
		"multicast address":             func(c *Config) { c.Interfaces[5].Addresses = []string{"224.0.0.1/24"} },
		"unspecified address":           func(c *Config) { c.Interfaces[5].Addresses = []string{"0.0.0.0/0"} },
		"network address":               func(c *Config) { c.Interfaces[5].Addresses = []string{"172.16.0.0/30"} },
		"address twice on one NIC":      func(c *Config) { c.Interfaces[5].Addresses = []string{"172.16.0.1/30", "172.16.0.1/30"} },
		"address on two NICs":           func(c *Config) { c.Interfaces[5].Addresses = []string{"10.0.0.5/30"} },
		"overlapping networks":          func(c *Config) { c.Interfaces[5].Addresses = []string{"10.0.0.77/25"} },
		"too many addresses":            func(c *Config) { c.Interfaces[5].Addresses = manyAddresses(MaxInterfaceAddresses + 1) },
		"gateway not on the network":    func(c *Config) { c.Interfaces[2].Gateway = "198.51.100.1" },
		"gateway the NIC's own":         func(c *Config) { c.Interfaces[2].Gateway = "10.0.0.5" },
		"gateway on a NIC without IP":   func(c *Config) { c.Interfaces[0].Gateway = "10.0.0.1" },
		"gateway junk":                  func(c *Config) { c.Interfaces[2].Gateway = "10.0.0.1/24" },
		"mtu too small":                 func(c *Config) { c.Interfaces[4].MTU = 500 },
		"mtu too big":                   func(c *Config) { c.Interfaces[4].MTU = 70000 },
		"mtu under the IPv6 minimum":    func(c *Config) { c.Interfaces[4].MTU = 1200 },
		"carries on the management NIC": func(c *Config) { c.Interfaces[2].Carries = []string{"signaling"} },
		"carries on the HA NIC":         func(c *Config) { c.Interfaces[5].Carries = []string{"media"} },
		"carries something unknown":     func(c *Config) { c.Interfaces[4].Carries = []string{"signaling", "voicemail"} },
		"carries twice":                 func(c *Config) { c.Interfaces[4].Carries = []string{"media", "media"} },
		"mac junk":                      func(c *Config) { c.Interfaces[0].MAC = "not-a-mac" },
		"mac on a vlan":                 func(c *Config) { c.Interfaces[4].MAC = "02:00:00:00:00:01" },
		"mac twice":                     func(c *Config) { c.Interfaces[0].MAC, c.Interfaces[1].MAC = "02:00:00:00:00:01", "02:00:00:00:00:01" },
		"too many interfaces":           func(c *Config) { c.Interfaces = append(c.Interfaces, manyEthernets(MaxInterfaces)...) },
		// from the security review
		"mtu on a bond member":                      func(c *Config) { c.Interfaces[0].MTU = 1500 },
		"mtu negative on a carrier":                 func(c *Config) { c.Interfaces[3].MTU = -1 },
		"mtu huge on a carrier":                     func(c *Config) { c.Interfaces[3].MTU = 1000000 },
		"vlan mtu above its parent":                 func(c *Config) { c.Interfaces[4].MTU = 9000 },
		"broadcast address":                         func(c *Config) { c.Interfaces[5].Addresses = []string{"172.16.0.3/30"} },
		"broadcast of a /24":                        func(c *Config) { c.Interfaces[5].Addresses = []string{"172.16.0.255/24"} },
		"this network":                              func(c *Config) { c.Interfaces[5].Addresses = []string{"0.0.0.1/30"} },
		"class E":                                   func(c *Config) { c.Interfaces[5].Addresses = []string{"240.0.0.1/30"} },
		"gateway the network address":               func(c *Config) { c.Interfaces[2].Gateway = "10.0.0.0" },
		"gateway the broadcast":                     func(c *Config) { c.Interfaces[2].Gateway = "10.0.0.255" },
		"gateway multicast":                         func(c *Config) { c.Interfaces[4].Gateway = "ff02::1" },
		"gateway v6 not link-local off the network": func(c *Config) { c.Interfaces[4].Gateway = "2001:db8:1::1" },
		"name lo":                                   func(c *Config) { c.Interfaces[5].Name = "lo" },
		"name all":                                  func(c *Config) { c.Interfaces[5].Name = "all" },
		"name default":                              func(c *Config) { c.Interfaces[5].Name = "default" },
		"name bonding_masters":                      func(c *Config) { c.Interfaces[5].Name = "bonding_masters" },
		"mac zero":                                  func(c *Config) { c.Interfaces[0].MAC = "00:00:00:00:00:00" },
		"mac broadcast":                             func(c *Config) { c.Interfaces[0].MAC = "ff:ff:ff:ff:ff:ff" },
		"mac multicast":                             func(c *Config) { c.Interfaces[0].MAC = "01:00:5e:00:00:01" },
		"default route without a gateway":           func(c *Config) { c.Interfaces[5].DefaultRoute = true },
		"two default routes of a family":            func(c *Config) { c.Interfaces[2].DefaultRoute, c.Interfaces[4].DefaultRoute = true, true },
		"default route on a carrier":                func(c *Config) { c.Interfaces[0].DefaultRoute = true },
		// from the second review
		"prefix too short v4": func(c *Config) { c.Interfaces[5].Addresses = []string{"172.16.0.1/1"} },
		"prefix too short v6": func(c *Config) {
			c.Interfaces[4].Addresses = []string{"192.0.2.10/24", "192.0.2.11/24", "2001:db8::11/0"}
		},
		"gateway 0/8": func(c *Config) {
			c.Interfaces[2].Addresses, c.Interfaces[2].Gateway = []string{"10.0.0.5/8"}, "0.0.0.1"
		},
		"gateway link-local v4":        func(c *Config) { c.Interfaces[2].Gateway = "169.254.1.1" },
		"v6 gateway on a v4-only link": func(c *Config) { c.Interfaces[2].Gateway6 = "fe80::1" },
		"gateway on the HA link":       func(c *Config) { c.Interfaces[5].Gateway = "172.16.0.2" },
		"default route on the HA link": func(c *Config) { c.Interfaces[5].DefaultRoute = true },
		"v4 gateway field holds v6":    func(c *Config) { c.Interfaces[4].Gateway = "2001:db8::1" },
		"v6 gateway field holds v4":    func(c *Config) { c.Interfaces[4].Gateway6 = "192.0.2.1" },
		"same vlan twice": func(c *Config) {
			c.Interfaces = append(c.Interfaces, Interface{Name: "eno3.x", Kind: "vlan", Parent: "eno3", VLANID: 100})
		},
		"ipv6 vlan under the v6 mtu": func(c *Config) { c.Interfaces[3].MTU = 1000; c.Interfaces[4].MTU = 0 },
		"gateway of a broadcast by order": func(c *Config) {
			c.Interfaces[2].Addresses, c.Interfaces[2].Gateway = []string{"10.1.0.5/16", "10.0.0.6/8"}, "10.1.255.255"
		},
		// the addresses the services use must be service addresses
		"listen on the management IP":   func(c *Config) { c.Listen.Address = "10.0.0.5" },
		"listen on no NIC":              func(c *Config) { c.Listen.Address = "198.51.100.77" },
		"media on the management IP":    func(c *Config) { c.RTPEngine.MediaAddresses = []string{"10.0.0.5"} },
		"media on the HA IP":            func(c *Config) { c.RTPEngine.MediaAddresses = []string{"172.16.0.1"} },
		"media on no NIC":               func(c *Config) { c.RTPEngine.MediaAddresses = []string{"198.51.100.77"} },
		"listen on a media-only NIC":    func(c *Config) { c.Interfaces[4].Carries = []string{"media"} },
		"media on a signaling-only NIC": func(c *Config) { c.Interfaces[4].Carries = []string{"signaling"} },
	}
	for name, mut := range cases {
		c := withNICs()
		mut(&c)
		err := c.Validate()
		if err == nil {
			t.Errorf("%s was accepted", name)
		} else if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v does not wrap ErrInvalid", name, err)
		}
	}
}

func manyAddresses(n int) []string {
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, "172.16.0."+strconv.Itoa(i+1)+"/24")
	}
	return out
}

func manyEthernets(n int) []Interface {
	var out []Interface
	for i := 0; i < n; i++ {
		out = append(out, Interface{Name: "x" + strconv.Itoa(i), Kind: "ethernet"})
	}
	return out
}

func TestTheInterfaceAddressesCanBeFoundByRole(t *testing.T) {
	c := withNICs()
	if got := c.Interfaces[2].Role; got != "management" {
		t.Fatal(got)
	}
	m, s, h := c.ManagementAddresses(), c.ServiceAddresses("signaling"), c.HAAddresses()
	if len(m) != 1 || m[0] != "10.0.0.5" || len(h) != 1 || h[0] != "172.16.0.1" {
		t.Errorf("%v %v", m, h)
	}
	if len(s) != 3 || s[0] != "192.0.2.10" {
		t.Errorf("%v", s)
	}
	if got := c.ServiceAddresses("media"); len(got) != 3 {
		t.Errorf("%v", got)
	}
}

func TestInterfacesAreReadStrictlyFromTheDocument(t *testing.T) {
	good := `{"listen":{"address":"192.0.2.10","udp_port":5060},"rtpengine":{"socket":"udp:127.0.0.1:22222","media_addresses":["192.0.2.11"]},"trunks":[],"routes":[],
"interfaces":[{"name":"eno1","kind":"ethernet","role":"management","addresses":["10.0.0.5/24"]},{"name":"eno2","kind":"ethernet","role":"service","addresses":["192.0.2.10/24","192.0.2.11/24"]}]}`
	if _, err := Parse(strings.NewReader(good)); err != nil {
		t.Fatal(err)
	}
	bad := strings.Replace(good, `"role":"management"`, `"role":"management","vlan":5`, 1)
	if _, err := Parse(strings.NewReader(bad)); err == nil {
		t.Error("an unknown field of an interface was accepted")
	}
	var c Config
	if err := json.Unmarshal([]byte(good), &c); err != nil || len(c.Interfaces) != 2 {
		t.Fatalf("%v", err)
	}
}

func TestAnIPv6LinkLocalGatewayAndOneDefaultRouteAreAccepted(t *testing.T) {
	c := withNICs()
	c.Interfaces[4].Gateway6 = "fe80::1"
	c.Interfaces[4].DefaultRoute = false // withNICs has the default route on the service link; here it is the management link's
	c.Interfaces[2].DefaultRoute = true
	c.Trunks[0].Host = "10.0.0.77" // a trunk on the network of its link, which has not the default route
	c.Trunks[0].LocalAddress = ""
	c.Interfaces[4].Addresses = []string{"192.0.2.10/24", "192.0.2.11/24", "2001:db8::11/64"}
	c.Trunks[0].Host = "192.0.2.77"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	// one per family: an IPv4 default route on the management link and an IPv6 one on the service link
	c.Interfaces[4].Gateway, c.Interfaces[4].DefaultRoute = "", true
	if err := c.Validate(); err != nil {
		t.Fatalf("one default route of each family: %v", err)
	}
}

func TestAnErrorDoesNotEchoWhatItWasGivenWithoutLimit(t *testing.T) {
	c := withNICs()
	c.Interfaces[5].Addresses = []string{strings.Repeat("9", 5000)}
	err := c.Validate()
	if err == nil || len(err.Error()) > 400 {
		t.Errorf("%v", err)
	}
	c = withNICs()
	c.Interfaces[0].Name = strings.Repeat("x", 5000)
	if err := c.Validate(); err == nil || len(err.Error()) > 400 {
		t.Errorf("%d", len(err.Error()))
	}
}

func TestTheManagementLinkNeedsTheSourcesThatMayReachIt(t *testing.T) {
	c := withNICs()
	c.Interfaces[2].AllowedSources = nil
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "allowed_sources") {
		t.Fatalf("a management link with no allowed sources would be unreachable, got %v", err)
	}
	cases := map[string][]string{
		"a host name":            {"ops.example.org"},
		"everyone":               {"0.0.0.0/0"},
		"everyone on IPv6":       {"::/0"},
		"wider than /8":          {"10.0.0.0/7"},
		"wider than /32 on IPv6": {"2001::/16"},
		"host bits set":          {"10.0.0.1/24"},
		"twice":                  {"10.0.0.0/24", "10.0.0.0/24"},
		"white space":            {" 10.0.0.0/24"},
		"not an address":         {"10.0.0"},
		"multicast":              {"224.0.0.0/8"},
		"unspecified":            {"0.0.0.0"},
	}
	for name, src := range cases {
		c := withNICs()
		c.Interfaces[2].AllowedSources = src
		if err := c.Validate(); err == nil {
			t.Errorf("%s: %v was accepted", name, src)
		}
	}
	c = withNICs()
	c.Interfaces[2].AllowedSources = nil
	for i := 0; i <= MaxAllowedSources; i++ {
		c.Interfaces[2].AllowedSources = append(c.Interfaces[2].AllowedSources, "10."+strconv.Itoa(i)+".0.0/16")
	}
	if err := c.Validate(); err == nil {
		t.Error("more than the most allowed sources was accepted")
	}
}

func TestTheManagementPortsHaveDefaultsAndOnlyTheManagementLinkHasThem(t *testing.T) {
	c := withNICs()
	m := c.Management()
	if m == nil || m.HTTPSPortOrDefault() != 8443 || m.SSHPortOrDefault() != 22 {
		t.Fatalf("defaults: %+v", m)
	}
	c.Interfaces[2].HTTPSPort, c.Interfaces[2].SSHPort = 9443, 2222
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if m := c.Management(); m.HTTPSPortOrDefault() != 9443 || m.SSHPortOrDefault() != 2222 {
		t.Fatalf("set: %+v", m)
	}
	bad := map[string]func(*Config){
		"api port out of range": func(c *Config) { c.Interfaces[2].HTTPSPort = 70000 },
		"ssh port negative":     func(c *Config) { c.Interfaces[2].SSHPort = -1 },
		"the same port twice":   func(c *Config) { c.Interfaces[2].HTTPSPort, c.Interfaces[2].SSHPort = 22, 22 },
		"sources on a service link": func(c *Config) {
			c.Interfaces[4].AllowedSources = []string{"10.0.0.0/24"}
		},
		"api port on the HA link": func(c *Config) { c.Interfaces[5].HTTPSPort = 8443 },
	}
	for name, f := range bad {
		c := withNICs()
		f(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if (&Config{}).Management() != nil {
		t.Error("a configuration without interfaces has no management link")
	}
}

func TestAManagementSourceNeedsAnAddressOfItsFamilyOnTheLink(t *testing.T) {
	c := withNICs() // bond0 has only an IPv4 address
	c.Interfaces[2].AllowedSources = []string{"2001:db8:1::/48"}
	if err := c.Validate(); err == nil {
		t.Error("IPv6 sources on a link with no IPv6 address: the firewall would have no rule for them and nobody could reach the link")
	}
	c = withNICs()
	c.Interfaces[2].AllowedSources = []string{"10.0.0.0/24", "2001:db8:1::/48"} // the IPv6 half has no address either: nothing ever matches it
	if err := c.Validate(); err == nil {
		t.Error("a source of a family the link has no address for was accepted")
	}
	c = withNICs()
	c.Interfaces[2].Addresses = []string{"10.0.0.5/24", "2001:db8:1::5/64"}
	c.Interfaces[2].AllowedSources = []string{"10.0.0.0/24", "2001:db8:1::/48"}
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
}
