// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// NarrowsMedia says whether the firewall of one configuration stops audio that the firewall of another lets in, which cuts it in calls that are up.
func TestNarrowsMedia(t *testing.T) {
	trunk := func(name, host string, nets ...string) config.Trunk {
		return config.Trunk{Name: name, Host: host, Port: 5060, Transport: "udp", MediaNetworks: nets}
	}
	of := func(changes ...func(*config.Config)) config.Config {
		c := nicConfig()
		c.RTPEngine.MediaAddresses = []string{"192.0.2.11"}
		c.Trunks = []config.Trunk{trunk("a", "203.0.113.5")}
		c.Routes, c.Security.AllowedSources, c.Classification = nil, nil, nil
		for _, f := range changes {
			f(&c)
		}
		return c
	}
	nets := func(n ...string) func(*config.Config) {
		return func(c *config.Config) { c.Trunks[0].MediaNetworks = n }
	}
	open := of()
	limited := of(nets("10.1.0.0/24"))
	second := func(n ...string) func(*config.Config) {
		return func(c *config.Config) { c.Trunks = append(c.Trunks, trunk("b", "203.0.113.6", n...)) }
	}
	noNIC := func(c *config.Config) { c.Interfaces = nil }
	remote := func(c *config.Config) { c.RTPEngine.Socket = "udp:10.9.9.9:2223" }
	for name, c := range map[string]struct {
		from, to config.Config
		want     bool
	}{
		"nothing changed":                       {limited, limited, false},
		"the restriction added":                 {open, limited, true},
		"the restriction removed":               {limited, open, false},
		"a network widened":                     {limited, of(nets("10.1.0.0/16")), false},
		"a network added":                       {limited, of(nets("10.1.0.0/24", "10.2.0.0/24")), false},
		"a network narrowed":                    {limited, of(nets("10.1.0.0/25")), true},
		"a network replaced":                    {limited, of(nets("10.2.0.0/24")), true},
		"one of two networks removed":           {of(nets("10.1.0.0/24", "10.2.0.0/24")), limited, true},
		"networks for one of two users only":    {of(second()), of(nets("10.1.0.0/24"), second()), false},
		"the last user without networks gone":   {of(nets("10.1.0.0/24"), second()), limited, true},
		"the last unlisted user gets a list":    {of(nets("10.1.0.0/24"), second()), of(nets("10.1.0.0/24"), second("10.2.0.0/24")), true},
		"a trunk without networks added":        {limited, of(nets("10.1.0.0/24"), second()), false},
		"a trunk and its network gone":          {of(nets("10.1.0.0/24"), second("10.2.0.0/24")), limited, true},
		"interfaces added with the restriction": {of(nets("10.1.0.0/24"), noNIC), limited, true},
		"interfaces added without one":          {of(noNIC), open, false},
		"interfaces removed":                    {limited, of(nets("10.1.0.0/24"), noNIC), false},
		"a relay on another host":               {of(remote), of(remote, nets("10.1.0.0/24")), false},
		"the media link carries signalling only": {open, of(func(c *config.Config) {
			c.Interfaces[4].Carries = []string{config.CarriesSignaling}
		}), true},
	} {
		if got := NarrowsMedia(c.from, c.to); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
