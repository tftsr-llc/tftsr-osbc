// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// withSet is valid() with one proxy set that the first trunk uses.
func withSet(elements ...ProxyElement) Config {
	c := valid()
	c.ProxySets = []ProxySet{{Name: "nodes", Elements: elements}}
	c.Trunks[0].ProxySets = []string{"nodes"}
	return c
}

// short writes an entry of the model for a comparison.
func short(e TrustedAddress) string {
	who := e.Host
	if who == "" {
		who = e.Network.String()
	}
	var ports []string
	for _, p := range e.Ports {
		ports = append(ports, p.String())
	}
	s := who + " [" + strings.Join(ports, ",") + "] " + strings.Join(e.Protocols.Names(), ",")
	if e.ProxySet != "" {
		s += " " + e.ProxySet
	}
	return s
}

func model(c Config, i int) []string {
	var out []string
	for _, e := range c.TrustedAddresses(c.Trunks[i]) {
		out = append(out, short(e))
	}
	return out
}

func TestTheModelOfATrunkHoldsItsAddressesAndTheMembersOfItsProxySets(t *testing.T) {
	c := withSet(
		ProxyElement{Address: "198.51.100.0/28"},
		ProxyElement{Address: "SIP.Carrier.example", Ports: []string{"5060"}, Protocols: []string{"sip-udp"}},
		ProxyElement{Address: "2001:db8::1", Ports: []string{"16384-32767"}, Protocols: []string{"rtp"}},
	)
	c.ProxySets[0].Elements = c.ProxySets[0].Elements[:2]
	c.Trunks[0].Alternates = []Alternate{{Host: "203.0.113.6", Port: 5060}}
	c.Trunks[0].MediaNetworks = []string{"203.0.113.64/26"}
	want := []string{
		"203.0.113.5/32 [] sip-udp,sip-tcp,sip-tls,msrp",
		"203.0.113.6/32 [] sip-udp,sip-tcp,sip-tls,msrp",
		"203.0.113.64/26 [] rtp,t38",
		"198.51.100.0/28 [] sip-udp,sip-tcp,sip-tls,rtp,t38,msrp nodes",
		"sip.carrier.example [5060] sip-udp nodes",
	}
	if got := model(c, 0); !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	// a trunk with a host name: the name, and its sources
	c.Trunks[1].Sources = []string{"192.0.2.77"}
	want = []string{"192.0.2.77/32 [] sip-udp,sip-tcp,sip-tls,msrp", "pbx.example.com [] sip-udp,sip-tcp,sip-tls,msrp"}
	if got := model(c, 1); !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// As before: a trunk with sources is not trusted at its own address unless it is listed.
func TestTheModelTrustsWhatWasTrustedBeforeAndNoMore(t *testing.T) {
	c := valid()
	c.Trunks[0].Sources = []string{"192.0.2.77"}
	if got := model(c, 0); !slices.Equal(got, []string{"192.0.2.77/32 [] sip-udp,sip-tcp,sip-tls,msrp"}) {
		t.Errorf("%q", got)
	}
}

func TestAProxySetPasses(t *testing.T) {
	for name, e := range map[string]ProxyElement{
		"an address":       {Address: "198.51.100.7"},
		"a network":        {Address: "198.51.100.0/24"},
		"a name":           {Address: "sip.carrier.example"},
		"ports and ranges": {Address: "198.51.100.7", Ports: []string{"5060", "16384-32767"}},
		"every protocol":   {Address: "198.51.100.7", Protocols: []string{"sip-udp", "sip-tcp", "sip-tls", "rtp", "t38", "msrp"}},
	} {
		if err := withSet(e).Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	c := valid() // a set that no trunk uses, of either family
	c.ProxySets = []ProxySet{{Name: "spare", Elements: []ProxyElement{{Address: "2001:db8::7"}}}}
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
}

func TestAProxySetRejects(t *testing.T) {
	cases := map[string]func(*Config){
		"a bad name":               func(c *Config) { c.ProxySets[0].Name, c.Trunks[0].ProxySets = `a"`, nil },
		"two of one name":          func(c *Config) { c.ProxySets = append(c.ProxySets, c.ProxySets[0]) },
		"no element":               func(c *Config) { c.ProxySets[0].Elements = nil },
		"no address":               func(c *Config) { c.ProxySets[0].Elements[0].Address = "" },
		"injection":                func(c *Config) { c.ProxySets[0].Elements[0].Address = `x"; exit; "` },
		"every address":            func(c *Config) { c.ProxySets[0].Elements[0].Address = "0.0.0.0/0" },
		"every v6 address":         func(c *Config) { c.ProxySets[0].Elements[0].Address = "::/0" },
		"host bits":                func(c *Config) { c.ProxySets[0].Elements[0].Address = "198.51.100.7/24" },
		"loopback":                 func(c *Config) { c.ProxySets[0].Elements[0].Address = "127.0.0.1" },
		"localhost":                func(c *Config) { c.ProxySets[0].Elements[0].Address = "localhost" },
		"the SBC itself":           func(c *Config) { c.ProxySets[0].Elements[0].Address = "192.0.2.10" },
		"port zero":                func(c *Config) { c.ProxySets[0].Elements[0].Ports = []string{"0"} },
		"port too high":            func(c *Config) { c.ProxySets[0].Elements[0].Ports = []string{"65536"} },
		"a range backwards":        func(c *Config) { c.ProxySets[0].Elements[0].Ports = []string{"200-100"} },
		"a port that is no number": func(c *Config) { c.ProxySets[0].Elements[0].Ports = []string{"5060 || 1"} },
		"a leading zero":           func(c *Config) { c.ProxySets[0].Elements[0].Ports = []string{"05060"} },
		"the same port twice":      func(c *Config) { c.ProxySets[0].Elements[0].Ports = []string{"5060", "5060"} },
		"too many ports": func(c *Config) {
			c.ProxySets[0].Elements[0].Ports = []string{"1", "2", "3", "4", "5", "6", "7", "8", "9"}
		},
		"unknown protocol":               func(c *Config) { c.ProxySets[0].Elements[0].Protocols = []string{"udp"} },
		"the same protocol twice":        func(c *Config) { c.ProxySets[0].Elements[0].Protocols = []string{"rtp", "rtp"} },
		"the same element twice":         func(c *Config) { c.ProxySets[0].Elements = append(c.ProxySets[0].Elements, c.ProxySets[0].Elements[0]) },
		"a trunk names no such set":      func(c *Config) { c.Trunks[0].ProxySets = []string{"other"} },
		"a trunk names a set twice":      func(c *Config) { c.Trunks[0].ProxySets = []string{"nodes", "nodes"} },
		"an address of the other family": func(c *Config) { c.ProxySets[0].Elements[0].Address = "2001:db8::7" },
		"too many elements": func(c *Config) {
			c.ProxySets[0].Elements = nil
			for i := range MaxProxyElements + 1 {
				c.ProxySets[0].Elements = append(c.ProxySets[0].Elements, ProxyElement{Address: fmt.Sprintf("198.51.100.%d", i+1)})
			}
		},
		"too many sets for a trunk": func(c *Config) {
			for i := range MaxTrunkProxySets {
				n := fmt.Sprintf("s%d", i)
				c.ProxySets = append(c.ProxySets, ProxySet{Name: n, Elements: c.ProxySets[0].Elements})
				c.Trunks[0].ProxySets = append(c.Trunks[0].ProxySets, n)
			}
		},
		"too many tests in the script": func(c *Config) {
			c.ProxySets[0].Elements = nil
			for i := range MaxProxyElements {
				c.ProxySets[0].Elements = append(c.ProxySets[0].Elements, ProxyElement{Address: fmt.Sprintf("10.%d.0.0/16", i)})
			}
			for i := range MaxProxyTests / MaxProxyElements {
				c.Trunks = append(c.Trunks, Trunk{Name: fmt.Sprintf("t%d", i), Host: fmt.Sprintf("203.0.113.%d", 100+i), Port: 5060, Transport: "udp", ProxySets: []string{"nodes"}})
			}
		},
	}
	for name, change := range cases {
		c := withSet(ProxyElement{Address: "198.51.100.7"})
		change(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Members that are one address are trusted for marking emergency calls as the trunk's own are; wide networks and names never.
func TestTheEmergencySourcesOfProxyMembers(t *testing.T) {
	c := withSet(
		ProxyElement{Address: "198.51.100.7"},
		ProxyElement{Address: "198.51.101.0/24"},
		ProxyElement{Address: "198.18.0.0/16"},
		ProxyElement{Address: "sip.carrier.example"},
		ProxyElement{Address: "198.51.100.99", Protocols: []string{"rtp"}},
	)
	c.Emergency = &Emergency{Numbers: []string{"911"}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	got := c.EmergencySources()
	for _, want := range []string{"198.51.100.7", "198.51.101.0/24"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s is not eligible: %q", want, got)
		}
	}
	for _, not := range []string{"198.18.0.0/16", "sip.carrier.example", "198.51.100.99"} {
		if slices.Contains(got, not) {
			t.Errorf("%s is eligible: %q", not, got)
		}
	}
}

func TestMSRPTakesTheMembersThatAreOneAddress(t *testing.T) {
	c := withSet(
		ProxyElement{Address: "198.51.100.7"},
		ProxyElement{Address: "198.51.100.8", Protocols: []string{"sip-udp"}},
		ProxyElement{Address: "198.51.101.0/24"},
		ProxyElement{Address: "sip.carrier.example"},
		ProxyElement{Address: "203.0.113.5", Protocols: []string{"msrp"}},
	)
	if got := c.MSRPAddresses(c.Trunks[0]); !slices.Equal(got, []string{"203.0.113.5", "198.51.100.7"}) {
		t.Errorf("%q", got)
	}
}

// Two trunks cannot be told apart by the source when a member of one holds an address of the other.
func TestProxyMembersCountWhenTrunksShareAnAddress(t *testing.T) {
	c := withSet(ProxyElement{Address: "198.51.100.0/24"})
	c.Trunks = append(c.Trunks, Trunk{Name: "other", Host: "198.51.100.9", Port: 5060, Transport: "udp", MediaSource: MediaSourceLearned})
	if got := c.CallerMediaFlags(c.Trunks[2]); got != "" {
		t.Errorf("the words %q for a caller that may be another trunk's", got)
	}
	if err := c.selectableBySource(c.Trunks[2]); err == nil {
		t.Error("a rule may select a trunk that shares an address")
	}
}

func TestProxyMembersAndTheMediaFirewall(t *testing.T) {
	c := valid()
	c.Trunks, c.Routes = c.Trunks[:1], nil
	c.ProxySets = []ProxySet{{Name: "nodes", Elements: []ProxyElement{{Address: "198.51.100.0/24"}, {Address: "198.18.0.1", Protocols: []string{"sip-udp"}}}}}
	c.Trunks[0].ProxySets = []string{"nodes"}
	// a trunk without media_networks stays open, as before: members never close a port
	nets, open := c.MediaPeers("192.0.2.11")
	if len(open) == 0 {
		t.Errorf("members alone closed the media ports to %q", nets)
	}
	// with media_networks, members that carry media are added
	c.Trunks[0].MediaNetworks = []string{"203.0.113.0/26"}
	nets, open = c.MediaPeers("192.0.2.11")
	if len(open) != 0 || !slices.Equal(nets, []string{"198.51.100.0/24", "203.0.113.0/26"}) {
		t.Errorf("networks %q, open %q", nets, open)
	}
	// a name cannot be written into the firewall. A set never widens it: the listed networks stay the limit, and the warning says so
	c.ProxySets[0].Elements = append(c.ProxySets[0].Elements, ProxyElement{Address: "media.carrier.example", Protocols: []string{"rtp"}})
	nets, open = c.MediaPeers("192.0.2.11")
	if len(open) != 0 || !slices.Equal(nets, []string{"198.51.100.0/24", "203.0.113.0/26"}) {
		t.Errorf("with a host name: networks %q, open %q", nets, open)
	}
	w := warningText(c, WarnMediaProxyName)
	if !strings.Contains(w, c.Trunks[0].Name) || strings.Contains(w, "media.carrier.example") {
		t.Errorf("warning %q", w)
	}
}

func warningText(c Config, code string) string {
	w, _ := warningOf(c, code)
	return w.Text
}

// A call from an address a name of an element resolved to is not taken for the trunk's by the rules: where a rule or emergency_by_rules names the trunk,
// that is said at the commit.
func TestAHostNameElementWhereRulesNameTheTrunkIsWarnedOf(t *testing.T) {
	for name, edit := range map[string]func(*Config){
		"a routing rule": func(c *Config) {
			c.Routing = []RoutingRule{{Name: "r", Pattern: "3*", FromTrunks: []string{c.Trunks[0].Name}, To: []string{c.Trunks[0].Name}}}
		},
		"a number rule": func(c *Config) {
			c.NumberRules = []NumberRule{{Name: "n", Stage: NumberInbound, Pattern: "3*", FromTrunks: []string{c.Trunks[0].Name}}}
		},
		"emergency_by_rules": func(c *Config) { c.Trunks[0].EmergencyByRules = true },
	} {
		c := withSet(ProxyElement{Address: "sip.carrier.example"})
		if w := warningText(c, WarnProxyNameRules); w != "" {
			t.Errorf("%s: warned with no rule: %q", name, w)
		}
		edit(&c)
		if w := warningText(c, WarnProxyNameRules); !strings.Contains(w, c.Trunks[0].Name) || strings.Contains(w, "carrier.example") {
			t.Errorf("%s: %q", name, w)
		}
		c.ProxySets[0].Elements[0].Address = "198.51.100.7"
		if w := warningText(c, WarnProxyNameRules); w != "" {
			t.Errorf("%s: warned of an address: %q", name, w)
		}
	}
}

// A proxy set never takes away: what a configuration trusted without it, it trusts with it.
func TestAPortLimitOfAMemberDoesNotNarrowTheTrunk(t *testing.T) {
	c := withSet(ProxyElement{Address: "203.0.113.5", Ports: []string{"9"}, Protocols: []string{"sip-udp"}})
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := model(c, 0)[0]; got != "203.0.113.5/32 [] sip-udp,sip-tcp,sip-tls,msrp" {
		t.Errorf("%q", got)
	}
}
