// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// classified is valid() with a TLS listener that verifies client certificates and two rules.
func classified() Config {
	c := valid()
	c.TLSContexts[0].VerifyClient = "required"
	c.Classification = []ClassificationRule{
		{Name: "block-lab", Action: ClassReject, Sources: []string{"198.51.100.66"}},
		{Name: "esinet", Action: ClassAllow, Sources: []string{"198.51.100.0/24"}, TLSPeerName: "esrp.example.gov"},
	}
	return c
}

func TestClassificationRulesPass(t *testing.T) {
	if err := classified().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestClassificationRulesRejected(t *testing.T) {
	cases := map[string]struct {
		change func(*Config)
		want   string
	}{
		"no name":            {func(c *Config) { c.Classification[0].Name = "" }, "name"},
		"name injection":     {func(c *Config) { c.Classification[0].Name = `a"; exit; "` }, "name"},
		"duplicate name":     {func(c *Config) { c.Classification[1].Name = "block-lab" }, "duplicate"},
		"no action":          {func(c *Config) { c.Classification[0].Action = "" }, "action"},
		"unknown action":     {func(c *Config) { c.Classification[0].Action = "accept" }, "action"},
		"nothing to match":   {func(c *Config) { c.Classification[0].Sources = nil }, "sources or tls_peer_name"},
		"transport alone":    {func(c *Config) { c.Classification[0].Sources, c.Classification[0].Transport = nil, "udp" }, "sources or tls_peer_name"},
		"host name source":   {func(c *Config) { c.Classification[0].Sources = []string{"pbx.example.com"} }, "IP address or a CIDR"},
		"junk source":        {func(c *Config) { c.Classification[0].Sources = []string{`1.2.3.4") { exit; }`} }, "source"},
		"host bits":          {func(c *Config) { c.Classification[0].Sources = []string{"10.1.2.3/8"} }, "host bits"},
		"source twice":       {func(c *Config) { c.Classification[0].Sources = []string{"10.0.0.1", "10.0.0.1/32"} }, "twice"},
		"too many sources":   {func(c *Config) { c.Classification[0].Sources = classAddresses(MaxClassSources + 1) }, "more than"},
		"v6 with no v6":      {func(c *Config) { c.Classification[0].Sources = []string{"2001:db8::1"} }, "family"},
		"bad transport":      {func(c *Config) { c.Classification[0].Transport = "sctp" }, "transport"},
		"no such listener":   {func(c *Config) { c.Listen.TCPPort, c.Classification[0].Transport = 0, "tcp" }, "transport"},
		"not a listener":     {func(c *Config) { c.Classification[0].LocalAddress = "192.0.2.99" }, "local_address"},
		"peer name over udp": {func(c *Config) { c.Classification[1].Transport = "udp" }, "tls_peer_name"},
		"peer name junk":     {func(c *Config) { c.Classification[1].TLSPeerName = `a") {exit;}` }, "tls_peer_name"},
		"peer not verified":  {func(c *Config) { c.TLSContexts[0].VerifyClient = "" }, "verify_client"},
		"peer no tls listener": {func(c *Config) {
			c.Listen.TLSPort, c.Listen.TLSContext, c.TLSContexts[0].VerifyClient = 0, "", ""
			c.Trunks, c.Routes = c.Trunks[:1], c.Routes[:1]
		}, "tls_peer_name"},
		"too many rules": {func(c *Config) {
			c.Classification = nil
			for i, a := range classAddresses(MaxClassificationRules + 1) {
				c.Classification = append(c.Classification, ClassificationRule{Name: fmt.Sprintf("r%d", i), Action: ClassAllow, Sources: []string{a}})
			}
		}, "more than"},
		// shadowing: a rule that can never be reached is a mistake
		"same rule again": {func(c *Config) {
			c.Classification = append(c.Classification, ClassificationRule{Name: "again", Action: ClassAllow, Sources: []string{"198.51.100.66"}})
		}, "never"},
		"inside an earlier range": {func(c *Config) {
			c.Classification[0].Sources = []string{"203.0.113.0/24"}
			c.Classification = append(c.Classification, ClassificationRule{Name: "one", Action: ClassAllow, Sources: []string{"203.0.113.9"}, Transport: "tcp"})
		}, "never"},
		"covered by two earlier rules": {func(c *Config) {
			c.Classification = []ClassificationRule{
				{Name: "a", Action: ClassReject, Sources: []string{"10.0.0.0/25"}}, {Name: "b", Action: ClassReject, Sources: []string{"10.0.0.128/25"}},
				{Name: "c", Action: ClassAllow, Sources: []string{"10.0.0.1", "10.0.0.200"}},
			}
		}, "never"},
		"behind a rule on the peer name alone": {func(c *Config) {
			c.Classification = []ClassificationRule{
				{Name: "a", Action: ClassAllow, TLSPeerName: "esrp.example.gov"},
				{Name: "b", Action: ClassReject, Sources: []string{"10.0.0.1"}, TLSPeerName: "ESRP.example.gov"},
			}
		}, "never"},
		// a reject rule that leaves a trunk no way to reach the SBC
		"rejects a whole trunk": {func(c *Config) { c.Classification[0].Sources = []string{"203.0.113.0/24"} }, "trunk"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := classified()
			tc.change(&c)
			err := c.Validate()
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error that says %q", err, tc.want)
			}
		})
	}
}

// A trunk with a host name is also trusted at whatever the name resolves to, so refusing its written addresses does not cut it off.
func TestRefusingTheWrittenAddressesOfAHostNameTrunkIsAllowed(t *testing.T) {
	c := classified()
	c.Trunks[0].Host, c.Trunks[0].Sources = "sbc.carrier.example", []string{"203.0.113.9"}
	c.Classification = []ClassificationRule{{Name: "old-pop", Action: ClassReject, Sources: []string{"203.0.113.9"}}}
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
}

func TestRulesThatAreNotShadowed(t *testing.T) {
	cases := map[string][]ClassificationRule{
		"narrow before wide": {
			{Name: "a", Action: ClassReject, Sources: []string{"10.0.0.1"}},
			{Name: "b", Action: ClassAllow, Sources: []string{"10.0.0.0/8"}},
		},
		"other transport": {
			{Name: "a", Action: ClassReject, Sources: []string{"10.0.0.0/8"}, Transport: "udp"},
			{Name: "b", Action: ClassAllow, Sources: []string{"10.0.0.1"}},
		},
		"other peer name": {
			{Name: "a", Action: ClassAllow, TLSPeerName: "one.example.gov"},
			{Name: "b", Action: ClassAllow, TLSPeerName: "two.example.gov"},
		},
		"partly covered": {
			{Name: "a", Action: ClassReject, Sources: []string{"10.0.0.0/25"}},
			{Name: "b", Action: ClassAllow, Sources: []string{"10.0.0.1", "10.0.0.200"}},
		},
		"a reject of one transport of a trunk": {
			{Name: "a", Action: ClassReject, Sources: []string{"203.0.113.5"}, Transport: "tcp"},
		},
	}
	for name, rules := range cases {
		t.Run(name, func(t *testing.T) {
			c := classified()
			c.Classification = rules
			if err := c.Validate(); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestExplicitRulesComeFirstAndGrantNoEmergencyEligibility(t *testing.T) {
	c := classified()
	c.Emergency = &Emergency{}
	p := c.Plan()
	if len(p.Classification) < 3 {
		t.Fatalf("rules %+v", p.Classification)
	}
	a, b := p.Classification[0], p.Classification[1]
	if a.Rule != "block-lab" || !a.Reject || !slices.Equal(a.Networks, []string{"198.51.100.66/32"}) || a.Group != "" {
		t.Errorf("first rule %+v", a)
	}
	if b.Rule != "esinet" || b.Reject || b.TLSPeerName != "esrp.example.gov" || b.Transport != "tls" || b.Emergency {
		t.Errorf("second rule %+v", b)
	}
	if got := p.EmergencySources(); slices.Contains(got, "198.51.100.0/24") || slices.Contains(got, "198.51.100.66/32") {
		t.Errorf("an explicit rule made an address eligible for emergency marking: %v", got)
	}
	if p.Classification[2].Rule != "" || p.Classification[2].Group != "carrier-a" {
		t.Errorf("the trunk's rule follows: %+v", p.Classification[2])
	}
}

func classAddresses(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("100.64.%d.%d", i/250, i%250+1)
	}
	return out
}
