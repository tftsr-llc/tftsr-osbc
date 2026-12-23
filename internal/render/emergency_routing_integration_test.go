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

// lostFromOwn adds the trunk own to those of startLoST, and a rule that sends its calls to 911 to psap-r.
func lostFromOwn(byRules bool) func(*config.Config) {
	return func(c *config.Config) {
		for i := range c.Trunks {
			c.Trunks[i].Sources = []string{fmt.Sprintf("192.0.2.%d", i+1)}
		}
		c.Trunks = append(c.Trunks, config.Trunk{Name: "own", Host: c.Listen.Address, Port: 5094, Transport: "udp", EmergencyByRules: byRules})
		c.Security.AllowedSources = nil
		c.Routing = []config.RoutingRule{{Name: "sos-out", Prefix: "911", FromTrunks: []string{"own"}, To: []string{"psap-r"}}}
	}
}

func TestATrunksDialledEmergencyCallsFollowTheRulesInsteadOfTheLocation(t *testing.T) {
	for _, tc := range []struct {
		byRules bool
		call    string
		first   string
		queries int
	}{
		{false, "911", "psap-b", 1}, // by the location
		{true, "911", "psap-r", 0},
		{true, "urn", "psap-b", 1},
		// a number with parameters is the number, and the trunk gets it as it was sent
		{false, "911;phone-context=+1", "psap-b", 1},
		{true, "911;phone-context=+1", "psap-r", 0},
		{false, "tel=911", "psap-b", 1},
		{true, "tel=911", "psap-r", 0},
	} {
		t.Run(fmt.Sprintf("%v %s", tc.byRules, tc.call), func(t *testing.T) {
			s := startLoST(t, 16, "", nil, lostFromOwn(tc.byRules))
			got := s.probe("sos-from:" + tc.call)
			if first, _, _ := strings.Cut(field(got, "seen"), ","); first != tc.first {
				t.Errorf("got %q, want %s first", got, tc.first)
			}
			if as := field(got, "as"); as != "" {
				t.Errorf("the trunks were asked for %s", as)
			}
			if n := strings.Count(s.read("lost.log"), "findService"); (n > 0) != (tc.queries > 0) {
				t.Errorf("%d location queries, want %d", n, tc.queries)
			}
		})
	}
}

// Mutation: without the check of the setting the call is looked up.
func TestTheProbeSeesACallThatIsLookedUpInSpiteOfTheSetting(t *testing.T) {
	s := startLoST(t, 16, "", func(f Files) { weaken(t, f, "if ($var(byrules) == 1) {", "if ($var(byrules) == 7) {") }, lostFromOwn(true))
	if first, _, _ := strings.Cut(field(s.probe("sos-from:911"), "seen"), ","); first != "psap-b" {
		t.Errorf("the probe does not see it: %q first", first)
	}
}

// Without location routing and without the emergency class, too: every site has the guarantee.
func TestA911CallWithParametersReachesTheTrunksAsItWasSent(t *testing.T) {
	s := startSBCConfig(t, fromOwn(), nil)
	for _, call := range []string{"911;phone-context=+1", "+911;x=y"} {
		if got := s.probe("sos-from:" + call); got != "seen=one,two,own final=500" {
			t.Errorf("%s: %q", call, got)
		}
	}
	if got := s.probe("sos-from:911%3Bx=y"); got != "seen= final=404" {
		t.Errorf("an escaped parameter is no parameter: %q", got)
	}
}

// A tel URI has no host, so only an emergency number in one is a call for this SBC. The trunk is asked for the number at its own address, as for a sip URI, and
// Kamailio gives a tel URI's number without its parameters.
func TestATelURIOfAnEmergencyNumberIsTakenAndNoOther(t *testing.T) {
	for name, change := range map[string]func(*config.Config){
		"no emergency class": func(*config.Config) {},
		"emergency class":    func(c *config.Config) { c.Emergency = &config.Emergency{Numbers: []string{"911"}} },
	} {
		t.Run(name, func(t *testing.T) {
			s := startSBCConfig(t, fromOwn(change, func(c *config.Config) { c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "two"}} }), nil)
			for call, want := range map[string]string{
				"tel=911":                  "seen=one,two,own final=500",
				"tel=911;phone-context=+1": "seen=one,two,own final=500 as=911,911,911",
				"tel=+911":                 "seen= final=403",
				"tel=15551234567":          "seen= final=403",
				"15551234567":              "seen=two final=500",
			} {
				if got := s.probe("sos-from:" + call); got != want {
					t.Errorf("%s: got %q, want %q", call, got, want)
				}
			}
		})
	}
	t.Run("location routing", func(t *testing.T) {
		s := startLoST(t, 16, "", nil, lostFromOwn(false))
		for _, call := range []string{"tel=+911", "tel=15551234567"} {
			if got := s.probe("sos-from:" + call); got != "seen= final=403" {
				t.Errorf("%s: got %q", call, got)
			}
		}
		if log := s.read("lost.log"); strings.Contains(log, "findService") {
			t.Error("a refused call was looked up")
		}
	})
}

// Mutation: with the check of the host as it was, the tel URI is refused.
func TestTheProbeSeesATelURIThatIsRefused(t *testing.T) {
	s := startSBCConfig(t, fromOwn(), func(f Files) { weaken(t, f, `if ($(ru{s.tolower}) =~ "^tel:") {`, `if ($ru =~ "^nothing:") {`) })
	if got := s.probe("sos-from:tel=911"); got != "seen= final=403" {
		t.Errorf("the probe does not see it: %q", got)
	}
}

// With user=phone Kamailio reads the user part as a telephone number and leaves its parameters out, so the trunk is asked for the number alone.
func TestA911CallWithUserPhoneReachesTheTrunksAsTheNumber(t *testing.T) {
	s := startSBCConfig(t, fromOwn(), nil)
	if got := s.probe("sos-from:phone=911;phone-context=+1"); got != "seen=one,two,own final=500 as=911,911,911" {
		t.Errorf("got %q", got)
	}
}

// Mutation: without the reading of the number the call finds nobody.
func TestTheProbeSeesA911CallWithParametersToNobody(t *testing.T) {
	s := startSBCConfig(t, fromOwn(), func(f Files) { weakenRoutes(t, f, `$var(num) =~ "^911;"`, `$var(num) =~ "^nobody;"`) })
	if got := s.probe("sos-from:911;phone-context=+1"); got != "seen= final=404" {
		t.Errorf("the probe does not see it: %q", got)
	}
}

// markedSBC has the emergency class, no route, and general rules and number rules.
func markedSBC(c *config.Config) {
	c.Emergency = &config.Emergency{Numbers: []string{"911"}, MaxInvitePerSec: 100, MaxPerSourcePerSec: 100}
	// every place of trunk one is kept for emergency calls
	c.Trunks[1].MaxCalls, c.Trunks[1].EmergencyReserved = 1, 1
	c.Routing = []config.RoutingRule{
		{Name: "full", Prefix: "1555", To: []string{"one"}},
		{Name: "us", Prefix: "1", To: []string{"two", "own"}},
	}
	c.NumberRules = []config.NumberRule{
		{Name: "ten", Stage: config.NumberInbound, Pattern: "[2-9]xxxxxxxxx", AddPrefix: "1"},
		{Name: "out", Stage: config.NumberOutbound, ToTrunks: []string{"own"}, Pattern: "1xxxxxxxxxx", RemoveLeft: 1, AddPrefix: "00"},
	}
}

func TestAMarkedCallKeepsItsPriorityAtTheTrunkOfAGeneralRule(t *testing.T) {
	s := startSBCConfig(t, fromOwn(markedSBC), nil)
	if got := s.probe("sos-from:15551234567"); got != "seen= final=503" {
		t.Errorf("an ordinary call finds no place: %q", got)
	}
	if got := s.probe("sos-from:15551234567:marked"); got != "seen=one final=500" {
		t.Errorf("a marked call has one: %q", got)
	}
}

// Mutation: without the second reading of the rules the marked call finds nobody.
func TestTheProbeSeesAMarkedCallThatNoRuleTakes(t *testing.T) {
	s := startSBCConfig(t, fromOwn(markedSBC), func(f Files) {
		weakenRoutes(t, f, "if ($var(found) == 0 && isflagset(2) && !(", "if ($var(found) == 7 && isflagset(2) && !(")
	})
	if got := s.probe("sos-from:15551234567:marked"); got != "seen= final=404" {
		t.Errorf("the probe does not see it: %q", got)
	}
}

// The number rules edit the number of a marked call only when nothing takes it as it was dialled. The second trunk is asked from the failure route: its outbound
// rule applies to the call of the last try there too, and to no other marked call.
func TestTheNumberRulesAreTheLastTryOfAMarkedCallInARunningSBC(t *testing.T) {
	s := startSBCConfig(t, fromOwn(markedSBC), nil)
	for _, tc := range []struct{ call, want string }{
		{"2025550123:marked", "seen=two,own final=500 as=12025550123,002025550123"},
		{"2025550123", "seen=two,own final=500 as=12025550123,002025550123"},
		{"12025550123:marked", "seen=two,own final=500"},
		{"12025550123", "seen=two,own final=500 as=12025550123,002025550123"},
		{"777:marked", "seen= final=404"},
		{"911:marked", "seen=one,two,own final=500"},
	} {
		if got := s.probe("sos-from:" + tc.call); strings.TrimSuffix(got, " ") != tc.want {
			t.Errorf("%s: got %q, want %q", tc.call, got, tc.want)
		}
	}
}

// An ESInet that sends the call back as a proxy does (the same Call-ID): the SBC answers 482, and the 482 that comes back for the first call ends it.
func TestA911CallThatComesBackWithItsCallIDIsRefusedAsALoop(t *testing.T) {
	s := startSBCConfig(t, fromOwn(func(c *config.Config) { c.Routes = []config.Route{{Name: "sos", Prefix: "911", Trunk: "two"}} }), nil)
	if got := s.probe("sos-loop"); got != "back=482 final=482 others=" {
		t.Errorf("got %q", got)
	}
}

// The script is loaded into the private memory of each process, which is limited. The longest lists of routing rules and number rules load, each rule with as
// many destinations as it may have and in both modes, with calls that may be marked, the lookup setting and the source rules.
func TestTheLongestRuleListsPassKamailioCheck(t *testing.T) {
	c := lostRenderConfig()
	c.Trunks[0].EmergencyByRules = true
	c.Routes = nil
	var to []string
	for i := range config.MaxRoutingDestinations {
		to = append(to, fmt.Sprintf("to%d", i))
		c.Trunks = append(c.Trunks, config.Trunk{Name: to[i], Host: fmt.Sprintf("203.0.113.%d", 100+i), Port: 5060, Transport: "udp"})
	}
	for i := range config.MaxRoutingRules {
		c.Routing = append(c.Routing, config.RoutingRule{Name: fmt.Sprintf("r%d", i), FromTrunks: []string{c.Trunks[0].Name}, Prefix: fmt.Sprint(20000 + i), To: to, Mode: []string{"", config.RoutingParallel}[i%2]})
	}
	for i := range config.MaxNumberRules {
		c.NumberRules = append(c.NumberRules, config.NumberRule{Name: fmt.Sprintf("n%d", i), Stage: config.NumberInbound, Pattern: fmt.Sprintf("%d*", 30000+i), AddPrefix: "1"})
	}
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureLoST))
	if err != nil {
		t.Fatal(err)
	}
	if out := checkWithKamailio(t, f); !strings.Contains(out, "config file ok") {
		t.Fatalf("unexpected kamailio output:\n%s", out)
	}
}
