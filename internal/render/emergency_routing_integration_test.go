// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"fmt"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// The three rules about emergency calls and the trunk they came from (docs/EMERGENCY.md), in a running SBC. The caller is the trunk "own": all trunks
// listen at the probe's address, and the others say that they send from elsewhere, so it alone is known by it. Every trunk refuses with 503: the probe prints the order in which a call was offered (test/siprobe/sosfrom.go).

// fromOwn is the trunks own, one and two, in this order, with no route.
func fromOwn(change ...func(*config.Config)) func(*config.Config) {
	return func(c *config.Config) {
		c.Trunks = []config.Trunk{
			{Name: "own", Host: c.Listen.Address, Port: 5094, Transport: "udp"},
			{Name: "one", Host: c.Listen.Address, Port: 5091, Transport: "udp", Sources: []string{"192.0.2.1"}},
			{Name: "two", Host: c.Listen.Address, Port: 5092, Transport: "udp", Sources: []string{"192.0.2.2"}},
		}
		c.Routes = nil
		for _, ch := range change {
			ch(c)
		}
	}
}

func TestA911CallNobodyRoutesIsOfferedToItsSourceLast(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*config.Config)
		want   string
	}{
		"nothing written":    {func(*config.Config) {}, "seen=one,two,own final=500"},
		"a route to it":      {func(c *config.Config) { c.Routes = []config.Route{{Name: "sos", Prefix: "911", Trunk: "own"}} }, "seen=own,one,two final=500"},
		"a route to another": {func(c *config.Config) { c.Routes = []config.Route{{Name: "sos", Prefix: "911", Trunk: "two"}} }, "seen=two,one,own final=500"},
		"a rule": {func(c *config.Config) {
			c.Routing = []config.RoutingRule{{Name: "sos", Prefix: "911", FromTrunks: []string{"own"}, To: []string{"own", "two"}}}
		}, "seen=own,two,one final=500"},
		"media that only it has": {func(c *config.Config) { c.Trunks[0].AllowedCodecs = []string{"PCMU"} }, "seen=one,two final=500"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := startSBCConfig(t, fromOwn(tc.change), nil).probe("sos-from:911"); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// Mutation: without the rule for the source the call goes back first.
func TestTheProbeSeesACallThatGoesBackFirst(t *testing.T) {
	s := startSBCConfig(t, fromOwn(), func(f Files) { weakenRoutes(t, f, `$var(grpt) =~ "^(own)$"`, `$var(grpt) =~ "^(nobody)$"`) })
	if got := s.probe("sos-from:911"); !strings.HasPrefix(got, "seen=own,") {
		t.Errorf("the probe does not see it: %q", got)
	}
}

func TestAMarkedCallFollowsTheRulesOfAnOrdinaryOneAndStaysAnEmergency(t *testing.T) {
	s := startSBCConfig(t, fromOwn(func(c *config.Config) {
		c.Emergency = &config.Emergency{Numbers: []string{"911"}, MaxInvitePerSec: 100, MaxPerSourcePerSec: 100}
		c.Routes = []config.Route{{Name: "uk", Prefix: "44", Trunk: "two"}}
		c.Routing = []config.RoutingRule{
			{Name: "us", FromTrunks: []string{"own"}, Prefix: "1555", To: []string{"two", "one"}},
			{Name: "ring", Prefix: "1666", To: []string{"one", "two"}, Mode: config.RoutingParallel},
			{Name: "nine", Prefix: "9", To: []string{"two"}},
			{Name: "to-uk", Prefix: "4", To: []string{"one"}},
		}
	}), nil)
	for _, tc := range []struct{ call, want string }{
		{"15551234567:marked", "seen=two,one final=500"},
		{"15551234567", "seen=two,one final=500"},
		{"16661234567:marked", "seen=one,two final=500"}, // one after another
		{"4420:marked", "seen=two final=500"},            // the route comes first for an emergency
		{"4420", "seen=one final=500"},
		{"777:marked", "seen= final=404"},
		{"911:marked", "seen=one,two,own final=500"}, // never by the rule for 9
		{"911", "seen=one,two,own final=500"},
	} {
		if got := s.probe("sos-from:" + tc.call); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.call, got, tc.want)
		}
	}
	if n := s.stat("emergency_admitted"); n != 6 {
		t.Errorf("%d calls had the priority of an emergency, want the four marked ones and the two to 911", n)
	}
}

func TestATrunksDialledEmergencyCallsFollowTheRulesInsteadOfTheLocation(t *testing.T) {
	own := func(byRules bool) func(*config.Config) {
		return func(c *config.Config) {
			for i := range c.Trunks {
				c.Trunks[i].Sources = []string{fmt.Sprintf("192.0.2.%d", i+1)}
			}
			c.Trunks = append(c.Trunks, config.Trunk{Name: "own", Host: c.Listen.Address, Port: 5094, Transport: "udp", EmergencyByRules: byRules})
			c.Security.AllowedSources = nil
			c.Routing = []config.RoutingRule{{Name: "sos-out", Prefix: "911", FromTrunks: []string{"own"}, To: []string{"psap-r"}}}
		}
	}
	for _, tc := range []struct {
		byRules bool
		call    string
		first   string
		queries int
	}{
		{false, "911", "psap-b", 1}, // by the location
		{true, "911", "psap-r", 0},
		{true, "urn", "psap-b", 1},
	} {
		t.Run(fmt.Sprintf("%v %s", tc.byRules, tc.call), func(t *testing.T) {
			s := startLoST(t, 16, "", nil, own(tc.byRules))
			got := s.probe("sos-from:" + tc.call)
			if first, _, _ := strings.Cut(field(got, "seen"), ","); first != tc.first {
				t.Errorf("got %q, want %s first", got, tc.first)
			}
			if n := strings.Count(s.read("lost.log"), "findService"); (n > 0) != (tc.queries > 0) {
				t.Errorf("%d location queries, want %d", n, tc.queries)
			}
		})
	}
}

// The rules for ordinary numbers are written twice when calls may be marked: the longest list still fits, with the lookup setting and the source rules in it.
func TestTheLongestRuleListForMarkedCallsPassesKamailioCheck(t *testing.T) {
	c := lostRenderConfig()
	c.Trunks[0].EmergencyByRules = true
	c.Trunks = append(c.Trunks, config.Trunk{Name: "third", Host: "203.0.113.9", Port: 5060, Transport: "udp"})
	c.Routes = nil
	for i := range config.MaxRoutingRules {
		c.Routing = append(c.Routing, config.RoutingRule{Name: fmt.Sprintf("r%d", i), FromTrunks: []string{"carrier-a"}, Prefix: fmt.Sprint(20000 + i), To: []string{"psap", "third"}})
	}
	c.Trunks[1].Host, c.Trunks[1].Transport, c.Trunks[1].Sources = "203.0.113.8", "udp", nil
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureLoST))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(f["routes.cfg"], "# routing rule emergency-net-marked-"); n != config.MaxRoutingRules {
		t.Fatalf("%d rules are read again", n)
	}
	if out := checkWithKamailio(t, f); !strings.Contains(out, "config file ok") {
		t.Fatalf("unexpected kamailio output:\n%s", out)
	}
}
