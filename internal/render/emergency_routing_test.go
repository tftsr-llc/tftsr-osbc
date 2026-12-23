// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// Where a call to 911 goes that nothing is written for, the calls of a trunk that follow the rules instead of a location lookup, and a call that is marked as
// an emergency and asks for an ordinary number (docs/EMERGENCY.md).

// ruleOf is the statement of a routing rule in route[DISPATCH].
func ruleOf(t *testing.T, dispatch, name string) string {
	t.Helper()
	i := strings.Index(dispatch, "# routing rule "+name+"\n")
	if i < 0 {
		t.Fatalf("no rule %s:\n%s", name, dispatch)
	}
	r := dispatch[i:]
	return r[:strings.Index(r, "$var(found) = 1;")]
}

func TestTheSourceOfACallNobodyRoutesIsItsLastDestination(t *testing.T) {
	d := dispatchOf(t, base()) // carrier-a has an address, pbx is a host name
	r := ruleOf(t, d, "emergency-net-911-from-carrier-a")
	wantIn(t, "the rule", r, `$var(found) == 0`, `$var(grpt) =~ "^(carrier-a)$"`, `$var(num) =~ "^911$"`, `$var(rt) = "pbx"`, `$var(rn1) = "carrier-a"`)
	if !strings.Contains(d, "route(SRC_GROUP);") || strings.Index(d, "route(SRC_GROUP);") > strings.Index(d, "# routing rule") {
		t.Error("the source is worked out before the rules")
	}
	if strings.Index(d, "# routing rule emergency-net-911-from-carrier-a\n") > strings.Index(d, "# routing rule emergency-net-911\n") {
		t.Error("the rule for the source comes before the one with no limit")
	}
	if strings.Contains(d, "from-pbx") {
		t.Error("a trunk that has no address in the configuration cannot be told as a source")
	}
}

func markedConfig() config.Config {
	c := emergencyConfig()
	c.Routing = []config.RoutingRule{
		{Name: "all", FromTrunks: []string{"psap"}, To: []string{"carrier-a"}},
		{Name: "sos", Prefix: "933", To: []string{"psap"}},
	}
	return c
}

func TestAMarkedCallFollowsTheOrdinaryRulesAfterTheRoutes(t *testing.T) {
	d := dispatchOf(t, markedConfig())
	i := strings.Index(d, `if ($var(found) == 0 && isflagset(2) && !($var(num) =~ "^(911|933)$")) {`)
	if i < 0 {
		t.Fatalf("no second reading of the rules:\n%s", d)
	}
	if i < strings.Index(d, "$sht(routes=>$var(pfx))") || i > strings.Index(d, "# trunk carrier-a") {
		t.Error("the second reading comes after the routes and before the trunks")
	}
	r := ruleOf(t, d[i:], "emergency-net-marked-all")
	wantIn(t, "the rule", r, `$var(found) == 0`, `$var(grpt) =~ "^(psap)$"`, `$var(num) =~ "^[0-9]+$"`, `$var(rt) = "carrier-a"`)
	if strings.Contains(r, "$var(sos)") {
		t.Error("the call is an emergency: the condition would keep it out")
	}
	if strings.Contains(d[:i], "emergency-net-marked") || strings.Contains(d[i:], "routing rule emergency-net-marked-sos") {
		t.Error("only the rules for ordinary numbers are read again, and only there")
	}
	if !strings.Contains(ruleOf(t, d, "all"), "$var(sos) == 0") {
		t.Error("911 is still kept out of a rule that is not written for it")
	}
}

func TestAMarkedCallIsTriedOnOneTrunkAfterAnother(t *testing.T) {
	c := markedConfig()
	c.Trunks = append(c.Trunks, config.Trunk{Name: "carrier-b", Host: "203.0.113.6", Port: 5060, Transport: "udp"})
	c.Routing = []config.RoutingRule{{Name: "ring", Prefix: "15", To: []string{"carrier-a", "carrier-b"}, Mode: config.RoutingParallel}}
	d := dispatchOf(t, c)
	r := ruleOf(t, d, "emergency-net-marked-ring")
	wantIn(t, "the rule", r, `$var(rt) = "carrier-a"`, `$var(rn1) = "carrier-b"`, `$var(rset) = "`)
	if strings.Contains(r, "$var(fork)") {
		t.Error("an emergency call is tried on one trunk after another")
	}
	if !strings.Contains(ruleOf(t, d, "ring"), "$var(fork) = 1;") {
		t.Error("an ordinary call still rings them at once")
	}
}

func TestATrunksDialledEmergencyCallsMayFollowTheRules(t *testing.T) {
	f := lostFiles(t, func(c *config.Config) { c.Trunks[0].EmergencyByRules = true })
	class := routeOf(f["kamailio.cfg"], "LOST_CLASS")
	at := strings.Index(class, "\tif (!($var(lu) =~ \"^urn:\")) {\n\t\troute(BY_RULES);\n\t\tif ($var(byrules) == 1) {\n\t\t\treturn;\n\t\t}\n\t}\n")
	if at < 0 || at > strings.Index(class, "route(EMERG_SRC);") {
		t.Fatalf("a dialled number is looked at before the call is taken for one routed by location:\n%s", class)
	}
	r := routeOf(f["routes.cfg"], "BY_RULES")
	addr := lostRenderConfig().Trunks[0].StaticAddresses()[0]
	wantIn(t, "route[BY_RULES]", r, "$var(byrules) = 0;", `if ($si == "`+addr+`") {`, "$var(byrules) = 1;")
	if strings.Count(r, "$var(byrules) = 1;") != 1 {
		t.Errorf("only the trunks that have the setting:\n%s", r)
	}
	if f = lostFiles(t, nil); strings.Contains(f["kamailio.cfg"]+f["routes.cfg"], "byrules") {
		t.Error("nothing of it is there without the setting")
	}
}

func TestTheSettingKnowsATrunkOnItsOwnListenerOnly(t *testing.T) {
	c := lostRenderConfig()
	c.Listen.Addresses = []string{"192.0.2.99"}
	c.Trunks[0].EmergencyByRules = true
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureLoST))
	if err != nil {
		t.Fatal(err)
	}
	wantIn(t, "route[BY_RULES]", routeOf(f["routes.cfg"], "BY_RULES"), `if ($Ri == "`+c.Trunks[0].Local(c.Listen)+`" && $si == "`)
}

// Nothing of the three is in the script of a configuration that none of them touches.
func TestAConfigurationWithARouteFor911AndTwoTrunksGetsNothingNew(t *testing.T) {
	c := base()
	c.Routes = append(c.Routes, config.Route{Name: "sos", Prefix: "911", Trunk: "pbx"})
	f, err := KamailioFor(c, license.Free())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"-from-", "SRC_GROUP", "BY_RULES", "marked"} {
		if strings.Contains(f["routes.cfg"], s) {
			t.Errorf("the script has %q", s)
		}
	}
}
