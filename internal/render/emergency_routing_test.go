// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"regexp"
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

// askedFor runs route[DISPATCH] of the script for a call to the Request-URI from an address that no trunk has.
func askedFor(t *testing.T, script, uri string, flags ...string) string {
	t.Helper()
	r := &scriptRun{t: t, script: script, src: "198.51.100.7", local: "192.0.2.10", uri: uri, tables: map[string]string{}, bodies: map[string][]string{}, flags: map[string]bool{}, vars: map[string]string{"lostcall": "0"}}
	for _, f := range flags {
		r.flags[f] = true
	}
	if r.route("DISPATCH") == runExit {
		return r.reply
	}
	if r.vars["found"] != "1" {
		return "404"
	}
	return r.destinations()
}

// The user part of a Request-URI may have parameters: "sip:911;phone-context=+1@host" is a call to 911 and goes where one goes.
func TestAnEmergencyNumberWithParametersIsRoutedAsTheNumber(t *testing.T) {
	c := base()
	c.Emergency = &config.Emergency{Numbers: []string{"112"}}
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA))
	if err != nil {
		t.Fatal(err)
	}
	free, err := KamailioFor(base(), license.Free())
	if err != nil {
		t.Fatal(err)
	}
	all := "[carrier-a pbx]"
	for _, script := range []string{f["routes.cfg"], free["routes.cfg"]} {
		for _, uri := range []string{"sip:911@h", "sip:911;phone-context=+1@h", "sip:911;PHONE-Context=+1;x=y@h", "SIP:911;x@h", "sips:911;x=y@h", "sip:911;@h", "sip:+911;x=y@h", "tel:911;phone-context=+1", "sip:911;x=y:pw@h"} {
			if got := askedFor(t, script, uri); got != all {
				t.Errorf("%s goes to %s, want %s", uri, got, all)
			}
		}
		// an escaped ";" is part of the name of a user, who is not 911: the marker does not match it either
		for _, uri := range []string{"sip:911%3Bx=y@h", "sip:9111;x=y@h", "sip:0911;x=y@h", "sip:15551234;x=y@h"} {
			if got := askedFor(t, script, uri); got != "404" {
				t.Errorf("%s goes to %s: only an emergency number is read without its parameters", uri, got)
			}
		}
	}
	if got := askedFor(t, f["routes.cfg"], "sip:112;x=y@h"); got != all {
		t.Errorf("a number of emergency.numbers: %s", got)
	}
	if got := askedFor(t, free["routes.cfg"], "sip:112;x=y@h"); got != "404" {
		t.Errorf("112 is no emergency number here: %s", got)
	}
}

// The one thing every configuration with a trunk got: the number is read without its parameters, one statement for each emergency number. It is only read so: the
// request keeps them.
func TestOnlyTheReadingOfAnEmergencyNumberIsNewEverywhere(t *testing.T) {
	d := dispatchOf(t, base())
	want := "\t$var(num) = $rU;\n\tif ($var(num) =~ \"^[+].\") {\n\t\t$var(num) = $(var(num){s.substr,1,0});\n\t}\n" +
		"\t# an emergency number is the number without the parameters of the user part (911;phone-context=+1)\n" +
		"\tif ($var(num) =~ \"^911;\") {\n\t\t$var(num) = \"911\";\n\t}\n"
	if strings.Count(d, want) != 1 || strings.Count(d, ";\")") != 1 {
		t.Errorf("route[DISPATCH] does not read the number so:\n%s", d)
	}
	wantIn(t, "the trunk", d, `$ru = "sip:" + $rU + "@`)
}

// A number rule edits digits only, so it cannot edit an emergency number that has parameters either.
func TestNoNumberRuleTakesANumberWithParameters(t *testing.T) {
	c := base()
	c.NumberRules = []config.NumberRule{{Name: "any", Stage: config.NumberInbound, Pattern: "*", AddPrefix: "1"}, {Name: "out", Stage: config.NumberOutbound, Pattern: "*", AddPrefix: "1"}}
	f := mustRender(t, c)
	found := regexp.MustCompile(`\$var\(nedit\) == 0 .*\$var\(nd\) =~ "([^"]+)"`).FindAllStringSubmatch(f["routes.cfg"], -1)
	if len(found) != 2 {
		t.Fatalf("%d number rules", len(found))
	}
	for _, m := range found {
		if e := regexp.MustCompile(m[1]); !e.MatchString("5551234") || e.MatchString("911;phone-context=+1") {
			t.Errorf("the rule takes numbers by %s", m[1])
		}
	}
}

// The rule with no limit takes every call to 911, so the condition that keeps 911 out of the rules for marked calls is a second lock. Here the first one is gone.
func TestAnEmergencyNumberIsKeptOutOfTheRulesForMarkedCallsByTheirOwnCondition(t *testing.T) {
	c := emergencyConfig()
	c.Routes = nil
	c.Routing = []config.RoutingRule{{Name: "all", Prefix: "9", To: []string{"carrier-a"}}}
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA))
	if err != nil {
		t.Fatal(err)
	}
	open := regexp.MustCompile(`(# routing rule emergency-net-911(?:-from-[a-z-]+)?\n\tif \()`).ReplaceAllString(f["routes.cfg"], `${1}$$var(found) == 7 && `)
	if open == f["routes.cfg"] {
		t.Fatal("no last rule for 911")
	}
	unlocked := strings.Replace(open, ` && !($var(num) =~ "^(911|933)$")) {`, ") {", 1)
	for _, uri := range []string{"sip:911@h", "sip:+911@h", "sip:911;x=y@h"} {
		if got := askedFor(t, open, uri, "2"); got != "404" {
			t.Errorf("%s follows a rule for ordinary numbers: %s", uri, got)
		}
		if got := askedFor(t, unlocked, uri, "2"); got != "[carrier-a]" {
			t.Errorf("%s: the condition decides nothing here: %s", uri, got)
		}
	}
	if got := askedFor(t, f["routes.cfg"], "sip:9420@h", "2"); got != "[carrier-a]" {
		t.Errorf("an ordinary number: %s", got)
	}
}

// The number rules are a last try for a marked call: its number as dialled goes through every rule and route first.
func TestTheNumberRulesAreTheLastTryOfAMarkedCall(t *testing.T) {
	c := emergencyConfig()
	c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}, {Name: "seven", Prefix: "7", Trunk: "carrier-a"}}
	c.Routing = []config.RoutingRule{{Name: "uk", Prefix: "44", To: []string{"psap"}}}
	c.NumberRules = []config.NumberRule{
		{Name: "ten", Stage: config.NumberInbound, Pattern: "[2-7]xxxxxxxxx", AddPrefix: "1"},
		{Name: "short", Stage: config.NumberInbound, Pattern: "20", RemoveLeft: 1, AddPrefix: "44"},
		{Name: "out", Stage: config.NumberOutbound, Pattern: "1xxxxxxxxxx", RemoveLeft: 1},
	}
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA))
	if err != nil {
		t.Fatal(err)
	}
	tables := map[string]string{"routes=>1": "carrier-a", "routes=>7": "carrier-a", "emergsrc=>" + c.Trunks[0].StaticAddresses()[0]: "1"}
	from := call{from: &c.Trunks[0], src: c.Trunks[0].StaticAddresses()[0], local: "192.0.2.10"}
	for _, tc := range []struct{ number, marked, ordinary string }{
		{"5551234567", "[carrier-a] as 5551234567", "[carrier-a] as 5551234567"},    // edited, and the outbound rule takes the 1 off again
		{"+5551234567", "[carrier-a] as +5551234567", "[carrier-a] as +5551234567"}, // the "+" stays where it was
		{"7551234567", "[carrier-a] as 7551234567", "[carrier-a] as 7551234567"},    // a route has it as dialled
		{"15551234567", "[carrier-a] as 15551234567", "[carrier-a] as 5551234567"},  // so does another: no number rule edits it, as before
		{"20", "[psap] as 440", "[psap] as 440"},                                    // a general rule, for the edited number
		{"8", "404", "404"},
		{"8;x=y", "404", "404"},
	} {
		k := from
		k.number = tc.number
		for _, k.marked = range []bool{true, false} {
			want := tc.ordinary
			if k.marked {
				want = tc.marked
			}
			if got := offered(t, c, f, tables, map[string][]string{}, k); got != want {
				t.Errorf("%s (marked %v) goes to %s, want %s", tc.number, k.marked, got, want)
			}
		}
	}
	r := f["routes.cfg"]
	if n := strings.Count(r, "# routing rule uk\n"); n != 1 {
		t.Errorf("the rules are written %d times", n)
	}
	// The configuration check refuses a rule that could make an emergency number. The script holds that too: the number is left, and nothing is edited twice.
	if n := strings.Count(routeOf(r, "DISPATCH"), "route(NUM_IN);"); n != 2 {
		t.Errorf("the inbound rules are read in %d places: before the routing of an ordinary call, and in the last try of a marked one", n)
	}
	wantIn(t, "route[NUM_IN]", routeOf(r, "NUM_IN"), `if (!($var(nn) =~ "^(911|933)$")) {`)
}

// Without inbound number rules, or without calls that may be marked, there is no last try in the script.
func TestTheLastTryIsOnlyWrittenWhereItCanHappen(t *testing.T) {
	in := []config.NumberRule{{Name: "ten", Stage: config.NumberInbound, Pattern: "xxxxxxxxxx", AddPrefix: "1"}}
	free, marked, both := base(), emergencyConfig(), emergencyConfig()
	free.NumberRules, both.NumberRules = in, in
	for name, tc := range map[string]struct {
		c    config.Config
		want bool
	}{"no emergency section": {free, false}, "no number rules": {marked, false}, "both": {both, true}} {
		f, err := KamailioFor(tc.c, licenseWith(license.FeatureNENA))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(f["routes.cfg"], "route[BY_NUMBER]"); got != tc.want {
			t.Errorf("%s: last try %v", name, got)
		}
	}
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
