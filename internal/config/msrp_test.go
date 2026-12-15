// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"strings"
	"testing"
)

// msrpConfig is a valid configuration with the MSRP relay: the emergency class, the section and the carrier-a trunk marked for MSRP.
func msrpConfig() Config {
	c := valid()
	c.Emergency = &Emergency{Numbers: []string{"911"}}
	c.MSRP = &MSRP{}
	c.Trunks[0].MSRP = true
	return c
}

func TestMSRPAccepted(t *testing.T) {
	for name, mut := range map[string]func(*Config){
		"as it is (defaults)": func(*Config) {},
		"every value": func(c *Config) {
			c.MSRP = &MSRP{Control: "127.0.0.1:9100", Port: 2900, MaxSessions: 500, MaxMessageBytes: 4096, ContentTypes: []string{"text/plain", "message/imdn+xml"}}
		},
		"an IPv6 loopback control": func(c *Config) { c.MSRP.Control = "[::1]:8097" },
		"every trunk":              func(c *Config) { c.Trunks[1].MSRP = true },
		"the section and no trunk": func(c *Config) { c.Trunks[0].MSRP = false },
	} {
		c := msrpConfig()
		mut(&c)
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMSRPRefused(t *testing.T) {
	for name, mut := range map[string]func(*Config){
		"a control address that is not loopback":   func(c *Config) { c.MSRP.Control = "192.0.2.1:8097" },
		"a control address that is a name":         func(c *Config) { c.MSRP.Control = "localhost:8097" },
		"a control address with no port":           func(c *Config) { c.MSRP.Control = "127.0.0.1" },
		"control port 0":                           func(c *Config) { c.MSRP.Control = "127.0.0.1:0" },
		"a port of 0 is not a port, 70000 neither": func(c *Config) { c.MSRP.Port = 70000 },
		"a negative port":                          func(c *Config) { c.MSRP.Port = -1 },
		"the SIP port":                             func(c *Config) { c.MSRP.Port = 5060 },
		"the control port as the relay port":       func(c *Config) { c.MSRP.Port = 8097 },
		"too many sessions":                        func(c *Config) { c.MSRP.MaxSessions = MaxMSRPSessions + 1 },
		"negative sessions":                        func(c *Config) { c.MSRP.MaxSessions = -1 },
		"a message limit over the maximum":         func(c *Config) { c.MSRP.MaxMessageBytes = MaxMSRPMessageBytes + 1 },
		"a negative message limit":                 func(c *Config) { c.MSRP.MaxMessageBytes = -5 },
		"a content type that is not one":           func(c *Config) { c.MSRP.ContentTypes = []string{"text plain"} },
		"a content type with parameters":           func(c *Config) { c.MSRP.ContentTypes = []string{"text/plain;charset=x"} },
		"a wildcard":                               func(c *Config) { c.MSRP.ContentTypes = []string{"*/*"} },
		"upper case":                               func(c *Config) { c.MSRP.ContentTypes = []string{"Text/Plain"} },
		"the same type twice":                      func(c *Config) { c.MSRP.ContentTypes = []string{"text/plain", "text/plain"} },
		"too many content types":                   func(c *Config) { c.MSRP.ContentTypes = many(MaxMSRPContentTypes+1, "text/t%d") },
		"a trunk for MSRP and no section":          func(c *Config) { c.MSRP = nil },
		"no emergency class":                       func(c *Config) { c.Emergency = nil },
	} {
		c := msrpConfig()
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMSRPDefaults(t *testing.T) {
	m := MSRP{}
	if m.ControlAddr() != "127.0.0.1:8097" || m.RelayPort() != 2855 || m.SessionLimit() != DefaultMSRPSessions || m.MessageLimit() != DefaultMSRPMessageBytes {
		t.Fatalf("%q %d %d %d", m.ControlAddr(), m.RelayPort(), m.SessionLimit(), m.MessageLimit())
	}
	if got := m.Types(); strings.Join(got, ",") != "text/plain,application/im-iscomposing+xml,message/imdn+xml" {
		t.Fatalf("%v", got)
	}
}

func TestMSRPSurvivesTheSharedForm(t *testing.T) {
	c := msrpConfig()
	s, _, err := Split(c)
	if err != nil || s.MSRP == nil {
		t.Fatal("the pair's configuration does not carry the section")
	}
}
