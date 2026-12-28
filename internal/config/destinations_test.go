// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// callable is an element calls can be sent to over UDP.
func callable(address string) ProxyElement {
	return ProxyElement{Address: address, Ports: []string{"5060"}, Protocols: []string{"sip-udp"}}
}

// sending is withSet() with the first trunk (UDP, host 203.0.113.5) sending its calls to the elements too.
func sending(elements ...ProxyElement) Config {
	c := withSet(elements...)
	c.Trunks[0].SendToProxySets = true
	return c
}

func targets(c Config, i int) []string {
	var out []string
	for _, d := range c.ProxyDestinations(c.Trunks[i]) {
		out = append(out, d.Host+":"+strconv.Itoa(d.Port))
	}
	return out
}

func TestOnlyOneAddressWithOnePortAndTheTrunksOwnSIPProtocolIsADestination(t *testing.T) {
	c := sending(
		callable("198.51.100.7"),
		ProxyElement{Address: "Node.Carrier.example", Ports: []string{"5070"}, Protocols: []string{"sip-udp", "rtp", "msrp"}},
		ProxyElement{Address: "198.51.100.64/28", Ports: []string{"5060"}, Protocols: []string{"sip-udp"}}, // a network
		ProxyElement{Address: "198.51.100.8", Protocols: []string{"sip-udp"}},                              // no port
		ProxyElement{Address: "198.51.100.9", Ports: []string{"5060", "5062"}, Protocols: []string{"sip-udp"}},
		ProxyElement{Address: "198.51.100.10", Ports: []string{"5060-5061"}, Protocols: []string{"sip-udp"}},
		ProxyElement{Address: "198.51.100.11", Ports: []string{"5060"}}, // every protocol: three SIP ones
		ProxyElement{Address: "198.51.100.12", Ports: []string{"5060"}, Protocols: []string{"sip-udp", "sip-tcp"}},
		ProxyElement{Address: "198.51.100.13", Ports: []string{"5060"}, Protocols: []string{"sip-tcp"}}, // not the trunk's transport
		ProxyElement{Address: "198.51.100.14", Ports: []string{"5060"}, Protocols: []string{"rtp"}},
		ProxyElement{Address: "203.0.113.5", Ports: []string{"5060"}, Protocols: []string{"sip-udp"}}, // the trunk itself
	)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got, want := targets(c, 0), []string{"198.51.100.7:5060", "node.carrier.example:5070"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestWithoutTheChoiceNoElementIsADestination(t *testing.T) {
	c := withSet(callable("198.51.100.7"))
	if got := targets(c, 0); got != nil {
		t.Errorf("%q", got)
	}
	if got := c.WithDestinations(c.Trunks[0]).Alternates; got != nil {
		t.Errorf("%v", got)
	}
}

func TestTheDestinationsFollowTheAlternatesAndAreNotListedTwice(t *testing.T) {
	c := sending(callable("203.0.113.6"), callable("198.51.100.7"))
	c.ProxySets = append(c.ProxySets, ProxySet{Name: "more", Elements: []ProxyElement{callable("198.51.100.7"), callable("198.51.100.8")}})
	c.Trunks[0].ProxySets = append(c.Trunks[0].ProxySets, "more")
	c.Trunks[0].Alternates = []Alternate{{Host: "203.0.113.6", Port: 5060}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range c.WithDestinations(c.Trunks[0]).Alternates {
		got = append(got, a.Host)
	}
	if want := []string{"203.0.113.6", "198.51.100.7", "198.51.100.8"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if len(c.Trunks[0].Alternates) != 1 {
		t.Error("the configuration was changed")
	}
}

func TestTheChoiceIsRefusedWithAReason(t *testing.T) {
	many := func(c *Config, n int) {
		var es []ProxyElement
		for i := range n {
			es = append(es, callable("198.51.100."+strconv.Itoa(i+1)))
		}
		c.ProxySets[0].Elements = es
	}
	for name, tc := range map[string]struct {
		change func(*Config)
		says   string
	}{
		"no proxy set":      {func(c *Config) { c.Trunks[0].ProxySets = nil }, "no element of its proxy sets can be called"},
		"no usable element": {func(c *Config) { c.ProxySets[0].Elements = []ProxyElement{{Address: "198.51.100.0/24"}} }, "exactly one port and only one SIP protocol, sip-udp"},
		"only the host":     {func(c *Config) { c.ProxySets[0].Elements = []ProxyElement{callable("203.0.113.5")} }, "no element"},
		"a host name trunk": {func(c *Config) { c.Trunks[0].Host = "sip.example.com" }, "IP address"},
		"weighted": {func(c *Config) {
			c.Trunks[0].Alternates = []Alternate{{Host: "203.0.113.6", Port: 5060}}
			c.Trunks[0].Distribution = "weighted"
		}, "weighted"},
		"too many": {func(c *Config) { many(c, MaxAlternates+1) }, "at most"},
		"too many with the alternates": {func(c *Config) {
			many(c, MaxAlternates)
			c.Trunks[0].Alternates = []Alternate{{Host: "203.0.113.6", Port: 5060}}
		}, "at most"},
	} {
		c := sending(callable("198.51.100.7"))
		tc.change(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: %v, want it to say %q", name, err, tc.says)
		}
	}
	c := sending()
	many(&c, MaxAlternates)
	if err := c.Validate(); err != nil {
		t.Errorf("the most there may be: %v", err)
	}
}

func TestDestinationsOfATLSTrunkNeedAServerName(t *testing.T) {
	c := withSet()
	c.ProxySets[0].Elements = []ProxyElement{{Address: "198.51.100.7", Ports: []string{"5061"}, Protocols: []string{"sip-tls"}}}
	c.Trunks[0].ProxySets = nil
	c.Trunks[1].Host, c.Trunks[1].ProxySets, c.Trunks[1].SendToProxySets = "203.0.113.20", []string{"nodes"}, true
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "tls_server_name") {
		t.Errorf("%v", err)
	}
	c.Trunks[1].TLSServerName = "pbx.example.com"
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
}

func TestAParallelRuleRefusesATrunkWithDestinations(t *testing.T) {
	c := forking()
	c.ProxySets = []ProxySet{{Name: "nodes", Elements: []ProxyElement{callable("198.51.100.7")}}}
	trunkNamed(&c, "second").ProxySets, trunkNamed(&c, "second").SendToProxySets = []string{"nodes"}, true
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "parallel rule cannot use") {
		t.Errorf("%v", err)
	}
}

// An element that gets calls and whose audio the media firewall does not let in is a call with no audio: the commit says so.
func TestAWarningWhenTheAudioOfADestinationIsNotLetIn(t *testing.T) {
	c := linksAB()
	c.Security.AllowedSources, c.Classification = nil, nil
	c.ProxySets = []ProxySet{{Name: "nodes", Elements: []ProxyElement{callable("198.51.100.7")}}}
	c.Trunks[0].ProxySets, c.Trunks[0].SendToProxySets = []string{"nodes"}, true
	c.Trunks[0].MediaNetworks = []string{"203.0.113.0/24"}
	w, ok := warningOf(c, WarnProxyMediaClosed)
	if !ok || w.Level != LevelWarning || !strings.Contains(w.Text, "trunk "+c.Trunks[0].Name) || strings.Contains(w.String(), "198.51.100.7") {
		t.Fatalf("%v %v", ok, w)
	}
	quiet := func(what string, change func(*Config)) {
		d := c
		d.Trunks = slices.Clone(c.Trunks)
		d.ProxySets = []ProxySet{{Name: "nodes", Elements: slices.Clone(c.ProxySets[0].Elements)}}
		change(&d)
		if w, ok := warningOf(d, WarnProxyMediaClosed); ok {
			t.Errorf("%s: %v", what, w)
		}
	}
	quiet("in media_networks", func(d *Config) { d.Trunks[0].MediaNetworks = []string{"198.51.100.0/24"} })
	quiet("audio from the SIP addresses", func(d *Config) { d.Trunks[0].MediaFromSIP = true })
	quiet("rtp on the element", func(d *Config) { d.ProxySets[0].Elements[0].Protocols = []string{"sip-udp", "rtp"} })
	quiet("no calls to elements", func(d *Config) { d.Trunks[0].SendToProxySets = false })
	quiet("nothing closed: the ports are open", func(d *Config) { d.Trunks[0].MediaNetworks = nil })
	quiet("no firewall", func(d *Config) { d.Interfaces = nil })
	// a host name is let in by its name only
	c.ProxySets[0].Elements[0] = callable("node.carrier.example")
	if _, ok := warningOf(c, WarnProxyMediaClosed); !ok {
		t.Error("a host name whose audio is not let in")
	}
	quiet("rtp on a host name", func(d *Config) { d.ProxySets[0].Elements[0].Protocols = []string{"sip-udp", "rtp"} })
}
