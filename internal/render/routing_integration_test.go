// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The probe dials 15551234567 and listens as the trunk "carrier-a". The route table sends every number that starts with 1 to a trunk nobody listens
// for ("elsewhere"), so the INVITE reaches the probe's trunk only when a routing rule picks "carrier-a". The attacker (127.0.0.1) is admitted by the
// classification rule "lab"; the caller sends from the address of "carrier-a".
func routingRules(rules ...config.RoutingRule) func(*config.Config) {
	return func(c *config.Config) {
		c.Trunks = append(c.Trunks, config.Trunk{Name: "elsewhere", Host: "192.0.2.99", Port: 5060, Transport: "udp"})
		c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "elsewhere"}, {Name: "sos", Prefix: "9", Trunk: "carrier-a"}}
		c.Classification = []config.ClassificationRule{
			{Name: "other", Action: config.ClassAllow, Sources: []string{"198.51.100.1"}},
			{Name: "lab", Action: config.ClassAllow, Sources: []string{"127.0.0.1"}},
		}
		c.Routing = rules
	}
}

func toCarrier(name, prefix string, trunks, rules []string) config.RoutingRule {
	return config.RoutingRule{Name: name, Prefix: prefix, FromTrunks: trunks, FromRules: rules, To: []string{"carrier-a"}}
}

func patterned(pattern string) config.RoutingRule {
	return config.RoutingRule{Name: "a", Pattern: pattern, To: []string{"carrier-a"}}
}

func TestRoutingRulesPickTheTrunkBySourceAndNumber(t *testing.T) {
	lab, carrier := []string{"lab"}, []string{"carrier-a"}
	for name, tc := range map[string]struct {
		rules   []config.RoutingRule
		probe   string
		matched bool
	}{
		"the classification rule and the prefix":    {[]config.RoutingRule{toCarrier("a", "1555", nil, lab)}, "acl-invite", true},
		"another prefix":                            {[]config.RoutingRule{toCarrier("a", "1556", nil, lab)}, "acl-invite", false},
		"another classification rule":               {[]config.RoutingRule{toCarrier("a", "1555", nil, []string{"other"})}, "acl-invite", false},
		"a prefix from anywhere":                    {[]config.RoutingRule{toCarrier("a", "1555", nil, nil)}, "acl-invite", true},
		"a trunk the caller is not":                 {[]config.RoutingRule{toCarrier("a", "", carrier, nil)}, "acl-invite", false},
		"the caller's trunk":                        {[]config.RoutingRule{toCarrier("a", "", carrier, nil)}, "route-invite", true},
		"a catch-all leaves 911 to the route table": {[]config.RoutingRule{{Name: "all", FromRules: lab, To: []string{"elsewhere"}}}, "first-invite-911", true},
		"a rule that names 911 takes it":            {[]config.RoutingRule{{Name: "sos", FromRules: lab, Prefix: "911", To: []string{"elsewhere"}}}, "first-invite-911", false},
		"a pattern of the whole number":             {[]config.RoutingRule{patterned("1[45]55xxxxxxx")}, "acl-invite", true},
		"a pattern one digit short":                 {[]config.RoutingRule{patterned("1[45]55xxxxxx")}, "acl-invite", false},
		"the first rule that matches wins": {[]config.RoutingRule{
			{Name: "first", Prefix: "15551", To: []string{"elsewhere"}},
			toCarrier("second", "", nil, lab),
		}, "acl-invite", false},
	} {
		t.Run(name, func(t *testing.T) {
			got := startSBCConfig(t, routingRules(tc.rules...), nil).probe(tc.probe)
			if strings.Contains(got, "trunk=INVITE") != tc.matched || strings.Contains(got, "SIP/2.0 403") {
				t.Errorf("want the rule's trunk %v: %q", tc.matched, got)
			}
		})
	}
}

// The caller is trunk "carrier-a" by its address although a classification rule admits it.
func TestATrunkIsKnownByItsAddressWhenARuleAdmitsIt(t *testing.T) {
	got := startSBCConfig(t, func(c *config.Config) {
		routingRules(toCarrier("a", "", []string{"carrier-a"}, nil))(c)
		c.Classification = []config.ClassificationRule{{Name: "caller", Action: config.ClassAllow, Sources: []string{c.Listen.Address}}}
	}, nil).probe("route-invite")
	if !strings.Contains(got, "trunk=INVITE") {
		t.Errorf("the trunk was not matched: %q", got)
	}
}

// Mutation: without the source worked out, a rule that names one matches nothing.
func TestTheRoutingProbeSeesAMissingSourceGroup(t *testing.T) {
	s := startSBCConfig(t, routingRules(toCarrier("a", "1555", nil, []string{"lab"})), func(f Files) {
		const from = "\troute(SRC_GROUP);\n"
		if !strings.Contains(f["routes.cfg"], from) {
			t.Fatalf("%q not found in routes.cfg; update this test", from)
		}
		f["routes.cfg"] = strings.Replace(f["routes.cfg"], from, "", 1)
	})
	if got := s.probe("acl-invite"); strings.Contains(got, "trunk=INVITE") {
		t.Errorf("probe failed to detect the missing source: %q", got)
	}
}
