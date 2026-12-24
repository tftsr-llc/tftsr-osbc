// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func routedByRules() config.Config {
	c := base()
	c.Trunks = append(c.Trunks, config.Trunk{Name: "psap", Host: "203.0.113.50", Port: 5060, Transport: "udp"},
		config.Trunk{Name: "spare", Host: "203.0.113.60", Port: 5060, Transport: "udp"})
	c.Classification = []config.ClassificationRule{
		{Name: "block", Action: config.ClassReject, Sources: []string{"198.51.100.66"}},
		{Name: "lab", Action: config.ClassAllow, Sources: []string{"198.51.100.0/24"}},
	}
	c.Routing = []config.RoutingRule{
		{Name: "lab-911", FromRules: []string{"lab"}, Prefix: "911", To: []string{"psap"}},
		{Name: "from-carrier", FromTrunks: []string{"carrier-a"}, To: []string{"spare"}},
		{Name: "n11", Prefix: "311", To: []string{"psap"}},
	}
	return c
}

func TestRoutingRulesAreReadInOrderBeforeTheRouteTable(t *testing.T) {
	f := mustRender(t, routedByRules())
	body := routeBody(t, f, "DISPATCH")
	at := 0
	for _, want := range []string{
		"route(SRC_GROUP);",
		"$var(sos) = 0;\n\tif ($var(num) =~ \"^(911)$\") {\n\t\t$var(sos) = 1;\n\t}",
		"# routing rule lab-911\n\tif ($var(found) == 0 && $var(grpr) =~ \"^(lab)$\" && $var(num) =~ \"^911[0-9]*$\") {\n\t\t$var(rt) = \"psap\";\n\t\t$var(found) = 1;\n\t}",
		"# routing rule from-carrier\n\tif ($var(found) == 0 && $var(sos) == 0 && $var(grpt) =~ \"^(carrier-a)$\" && $var(num) =~ \"^[0-9]+$\") {\n\t\t$var(rt) = \"spare\";",
		"# routing rule n11\n\tif ($var(found) == 0 && $var(sos) == 0 && $var(num) =~ \"^311[0-9]*$\") {",
		"if ($var(found) == 0 && $var(nl) >= 4) {",
		"# trunk psap",
	} {
		i := strings.Index(body[at:], want)
		if i < 0 {
			t.Fatalf("no %q after offset %d in\n%s", want, at, body)
		}
		at += i
	}
	// the destinations of the rules have their blocks
	for _, name := range []string{"carrier-a", "pbx", "psap", "spare"} {
		if !strings.Contains(body, "# trunk "+name+"\n") {
			t.Errorf("no block for trunk %s", name)
		}
	}
	classes := routeBody(t, f, "SRC_RULE")
	i := strings.Index(classes, "if (($si == \"198.51.100.66\")) {\n\t\t$var(grpr) = \"\";\n\t\treturn;\n\t}")
	j := strings.Index(classes, "if ((is_in_subnet($si, \"198.51.100.0/24\"))) {\n\t\t$var(grpr) = \"lab\";\n\t\treturn;\n\t}")
	if i < 0 || j <= i {
		t.Errorf("classification rules in order, got %d %d in\n%s", i, j, classes)
	}
	// the trunk is looked for whether or not a rule took the source
	group := routeBody(t, f, "SRC_GROUP")
	k := strings.Index(group, "route(SRC_RULE);")
	l := strings.Index(group, "if ($si == \"203.0.113.5\") {\n\t\t$var(grpt) = \"carrier-a\";\n\t\treturn;\n\t}")
	if k < 0 || l <= k {
		t.Errorf("rules then trunks, got %d %d in\n%s", k, l, group)
	}
	if strings.Contains(group, "\"pbx\"") {
		t.Error("a trunk no rule selects on is looked for")
	}
}

func TestAMarkedEmergencyCallIsLeftAloneByOtherRules(t *testing.T) {
	c := routedByRules()
	c.Emergency = &config.Emergency{Numbers: []string{"112"}}
	body := routeBody(t, mustRender(t, c), "DISPATCH")
	if !strings.Contains(body, "if (isflagset(2) || $var(num) =~ \"^(112|911)$\") {\n\t\t$var(sos) = 1;") {
		t.Errorf("a marked call and the configured numbers are emergency calls:\n%s", body)
	}
}

func TestRoutingRulesNeedNoRouteTable(t *testing.T) {
	c := routedByRules()
	c.Routes = nil
	body := routeBody(t, mustRender(t, c), "DISPATCH")
	for _, want := range []string{"$var(found) = 0;", "$var(num) = $rU;", "# routing rule lab-911", "# trunk psap\n"} {
		if !strings.Contains(body, want) {
			t.Errorf("want %q in\n%s", want, body)
		}
	}
	if strings.Contains(body, "$sht(routes=>") {
		t.Error("the route table is read although there is no route")
	}
}

// Rules that name no source do not need the call's source worked out, and no rule at all leaves the script as it was.
func TestSourceGroupsOnlyWhenARuleNamesASource(t *testing.T) {
	c := routedByRules()
	c.Routing = c.Routing[2:]
	// a route to each trunk that has an address leaves nothing for the safety net to choose by the source
	c.Routes = append(c.Routes, config.Route{Name: "s1", Prefix: "9", Trunk: "carrier-a"}, config.Route{Name: "s2", Prefix: "91", Trunk: "psap"},
		config.Route{Name: "s3", Prefix: "911", Trunk: "spare"})
	f := mustRender(t, c)
	if strings.Contains(f["routes.cfg"], "SRC_GROUP") {
		t.Error("SRC_GROUP without a rule that names a source")
	}
	c.Routing = nil
	f = mustRender(t, c)
	// (the 911 safety net's own rules are always there; a rule a person wrote is not)
	for _, m := range regexp.MustCompile(`# routing rule (\S+)`).FindAllStringSubmatch(f["routes.cfg"], -1) {
		if !strings.HasPrefix(m[1], "emergency-net-") {
			t.Errorf("rule statements without rules: %s", m[1])
		}
	}
	if strings.Contains(f["routes.cfg"], "$var(grp") {
		t.Error("a source group without a rule that names one")
	}
}

func TestARoutingSourceOnSeveralListenersIsBoundToTheTrunksAddress(t *testing.T) {
	c := routedByRules()
	c.Listen.Addresses = []string{"192.0.2.20"}
	c.Trunks[0].LocalAddress = "192.0.2.20"
	c.Trunks[1].Sources = []string{"203.0.113.6"} // a host name needs them with several listeners
	group := routeBody(t, mustRender(t, c), "SRC_GROUP")
	if !strings.Contains(group, "if ($Ri == \"192.0.2.20\" && $si == \"203.0.113.5\") {") {
		t.Errorf("the trunk's source is not bound to its listener:\n%s", group)
	}
}

// A retransmission that arrives while the call is still being set up must not be routed again: it is not read for emergency markers, so a rule could
// take it elsewhere and refuse it there, and the caller would take that answer for the call's.
func TestWithRulesARetransmissionIsAbsorbedBeforeRouting(t *testing.T) {
	const held = "$sht(calls=>$var(fk)) == $via0(branch)) {\n"
	branch := func(c config.Config) string {
		_, after, ok := strings.Cut(mustRender(t, c)["kamailio.cfg"], held)
		if !ok {
			t.Fatal("no retransmission test")
		}
		body, _, _ := strings.Cut(after, "\n\t}\n")
		return body
	}
	if got := branch(routedByRules()); !strings.HasSuffix(got, "exit;") {
		t.Errorf("with rules: %q", got)
	}
	none := base()
	none.Trunks, none.Routes = nil, nil // with a trunk the 911 safety net is a set of rules
	if got := branch(none); !strings.HasSuffix(got, "return;") {
		t.Errorf("without rules the script is as it was: %q", got)
	}
}

func TestARoutingPatternIsTestedAsItsExpression(t *testing.T) {
	c := routedByRules()
	c.Routing = []config.RoutingRule{{Name: "n11", Pattern: "[2-9]11", To: []string{"psap"}}, {Name: "own", Pattern: "911*", To: []string{"spare"}}}
	body := routeBody(t, mustRender(t, c), "DISPATCH")
	for _, want := range []string{
		"if ($var(found) == 0 && $var(sos) == 0 && $var(num) =~ \"^[23456789]11$\") {",
		"if ($var(found) == 0 && $var(num) =~ \"^911[0-9]*$\") {",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("want %q in\n%s", want, body)
		}
	}
}
