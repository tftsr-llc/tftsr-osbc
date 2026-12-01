// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"strings"
	"testing"
)

// withTLSAlternates is withTLS() with the TLS trunk reached by IP addresses and a server name every address's certificate must name.
func withTLSAlternates() Config {
	c := withTLS()
	c.Trunks[1].Host = "203.0.113.20"
	c.Trunks[1].TLSServerName = "pbx.example.com"
	c.Trunks[1].Alternates = []Alternate{{Host: "203.0.113.21", Port: 5061}, {Host: "203.0.113.22", Port: 5062}}
	return c
}

func TestATLSTrunkMayHaveAlternatesWhenTheCertificateIsCheckedByName(t *testing.T) {
	if err := withTLSAlternates().Validate(); err != nil {
		t.Fatal(err)
	}
}

// Each address is probed with the trunk's server name and its certificate must name it: without a host name to match, the addresses
// could not share the check.
func TestTLSAlternatesNeedAServerNameThatIsAHostName(t *testing.T) {
	for name, set := range map[string]func(*Trunk){
		"no server name":       func(tr *Trunk) { tr.TLSServerName = "" },
		"an address as a name": func(tr *Trunk) { tr.TLSServerName = "203.0.113.20" },
	} {
		c := withTLSAlternates()
		set(&c.Trunks[1])
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), "tls_server_name") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTheOtherAlternateRulesHoldOnATLSTrunkToo(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"a hostname primary":   func(c *Config) { c.Trunks[1].Host = "pbx.example.com" },
		"a hostname alternate": func(c *Config) { c.Trunks[1].Alternates[0].Host = "backup.example.com" },
		"a loopback alternate": func(c *Config) { c.Trunks[1].Alternates[0].Host = "127.0.0.1" },
		"too many":             func(c *Config) { c.Trunks[1].Alternates = manyAlternates(MaxAlternates + 1) },
	} {
		c := withTLSAlternates()
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
