// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"strings"
	"testing"
)

// withAlternates is valid() with backup addresses on the UDP trunk.
func withAlternates() Config {
	c := valid()
	c.Trunks[0].Alternates = []Alternate{{Host: "203.0.113.6", Port: 5060}, {Host: "203.0.113.7", Port: 5062}}
	return c
}

func TestATrunkMayListAlternateAddresses(t *testing.T) {
	if err := withAlternates().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestAlternatesAreRefusedWhenTheyCannotWork(t *testing.T) {
	cases := map[string]func(*Config){
		"a TLS trunk":              func(c *Config) { c.Trunks[1].Alternates = []Alternate{{Host: "203.0.113.9", Port: 5061}} },
		"a hostname alternate":     func(c *Config) { c.Trunks[0].Alternates[0].Host = "backup.example.com" },
		"a hostname primary":       func(c *Config) { c.Trunks[0].Host = "carrier.example.com" },
		"a loopback alternate":     func(c *Config) { c.Trunks[0].Alternates[0].Host = "127.0.0.1" },
		"an unspecified alternate": func(c *Config) { c.Trunks[0].Alternates[0].Host = "0.0.0.0" },
		"a port of zero":           func(c *Config) { c.Trunks[0].Alternates[0].Port = 0 },
		"a port out of range":      func(c *Config) { c.Trunks[0].Alternates[0].Port = 70000 },
		"the primary again":        func(c *Config) { c.Trunks[0].Alternates[0] = Alternate{Host: "203.0.113.5", Port: 5060} },
		"the same one twice":       func(c *Config) { c.Trunks[0].Alternates[1] = c.Trunks[0].Alternates[0] },
		"too many":                 func(c *Config) { c.Trunks[0].Alternates = manyAlternates(MaxAlternates + 1) },
		"an injected host":         func(c *Config) { c.Trunks[0].Alternates[0].Host = `203.0.113.6"; exit; "` },
		"the other address family": func(c *Config) { c.Trunks[0].Alternates[0].Host = "2001:db8::6" },
		"the SBC itself":           func(c *Config) { c.Trunks[0].Alternates[0] = Alternate{Host: c.Listen.Address, Port: c.Listen.UDPPort} },
	}
	for name, mutate := range cases {
		c := withAlternates()
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func manyAlternates(n int) []Alternate {
	out := make([]Alternate, n)
	for i := range out {
		out[i] = Alternate{Host: "203.0.113.50", Port: 6000 + i}
	}
	return out
}

func TestTheAddressesOfATrunkAreItsOwnAndItsAlternates(t *testing.T) {
	got := strings.Join(withAlternates().Trunks[0].StaticAddresses(), ",")
	if got != "203.0.113.5,203.0.113.6,203.0.113.7" {
		t.Errorf("addresses %q", got)
	}
	c := withAlternates()
	c.Trunks[0].Sources = []string{"198.51.100.1"}
	if got := strings.Join(c.Trunks[0].StaticAddresses(), ","); got != "198.51.100.1,203.0.113.6,203.0.113.7" {
		t.Errorf("with sources %q (an alternate must always be a source, the primary only when no sources are listed)", got)
	}
}
