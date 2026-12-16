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
			c.MSRP = &MSRP{Port: 2900, MaxSessions: 500, MaxMessageBytes: 4096, ContentTypes: []string{"text/plain", "message/imdn+xml"}}
		},
		"every trunk": func(c *Config) { c.Trunks[1].MSRP = true; c.Trunks[1].Sources = []string{"198.51.100.40"} },
		"a name and its sources": func(c *Config) {
			c.Trunks[0].Host = "carrier.example.com"
			c.Trunks[0].Sources = []string{"203.0.113.5", "203.0.113.6"}
		},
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
		"a relay port that is the TCP SIP port":    func(c *Config) { c.Listen.TCPPort = 5080; c.MSRP.Port = 5080 },
		"a relay port that is the TLS SIP port":    func(c *Config) { c.Listen.TLSPort = 5081; c.Listen.TLSContext = "main"; c.MSRP.Port = 5081 },
		"a relay port in the ephemeral range":      func(c *Config) { c.MSRP.Port = 12000 },
		"a capture feed to the control port": func(c *Config) {
			c.Capture = &Capture{Feeds: []CaptureFeed{{Name: "x", Type: CaptureTypeHEP, Address: "127.0.0.1:8097", Transport: "tcp", InsecurePlaintext: true, SIP: true}}}
		},
		"content types that are too much together": func(c *Config) {
			c.MSRP.ContentTypes = nil
			for _, l := range "abcdefghijkl" {
				c.MSRP.ContentTypes = append(c.MSRP.ContentTypes, "application/"+strings.Repeat(string(l), 60)+"x")
			}
			c.MSRP.ContentTypes = append(c.MSRP.ContentTypes, "application/"+strings.Repeat("m", 63))
			c.MSRP.ContentTypes = append(c.MSRP.ContentTypes, "application/"+strings.Repeat("n", 63))
			c.MSRP.ContentTypes = append(c.MSRP.ContentTypes, "application/"+strings.Repeat("o", 63))
		},
		"a content type with a dollar sign": func(c *Config) { c.MSRP.ContentTypes = []string{"text/$ru"} },
		"no emergency class":                func(c *Config) { c.Emergency = nil },
		// the relay lets only the addresses of the trunk connect to a session, so a trunk whose address is not known has none
		"a trunk by name and no sources": func(c *Config) { c.Trunks[0].Host = "carrier.example.com" },
		"a trunk with too many addresses": func(c *Config) {
			c.Trunks[0].Sources = many(MaxMSRPTrunkAddresses+1, "198.51.100.%d")
		},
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

// The control address is fixed (the socket unit and the firewall rule of the sidecar name it): a document that sets it is refused as an unknown field.
func TestMSRPControlAddressIsNotConfigurable(t *testing.T) {
	doc := `{"listen":{"address":"192.0.2.10","udp_port":5060,"tcp_port":5060},"msrp":{"control":"127.0.0.1:9100"}}`
	if _, err := Parse(strings.NewReader(doc)); err == nil {
		t.Fatal("accepted")
	}
}
