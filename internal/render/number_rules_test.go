// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func numberedByRules() config.Config {
	c := routedByRules()
	c.Emergency = &config.Emergency{Numbers: []string{"112"}}
	c.NumberRules = []config.NumberRule{
		{Name: "us-in", Stage: config.NumberInbound, FromTrunks: []string{"carrier-a"}, Pattern: "1xxxxxxxxxx", RemoveLeft: 1},
		{Name: "lab-in", Stage: config.NumberInbound, FromRules: []string{"lab"}, Pattern: "0xxxxxxx*", RemoveLeft: 1, RemoveRight: 1, AddPrefix: "9", AddSuffix: "7"},
		{Name: "psap-out", Stage: config.NumberOutbound, ToTrunks: []string{"psap"}, Pattern: "xxxxxxxxxx", AddPrefix: "1"},
		{Name: "all-out", Stage: config.NumberOutbound, Pattern: "5xxx", AddSuffix: "00"},
	}
	return c
}

func TestInboundNumberRulesEditTheNumberBeforeRouting(t *testing.T) {
	f := mustRender(t, numberedByRules())
	// a call that is marked as an emergency is edited in the last try only (TestTheNumberRulesAreTheLastTryOfAMarkedCall)
	body := routeBody(t, f, "DISPATCH") + routeBody(t, f, "NUM_IN") + routeBody(t, f, "BY_NUMBER") + routeBody(t, f, "RULES")
	at := 0
	for _, want := range []string{
		"if ($rU == $null) {",
		"route(SRC_GROUP);",
		"if (!isflagset(2)) {\n\t\troute(NUM_IN);",
		"\troute(BY_NUMBER);",
		"# number rules (inbound)",
		"$var(nsos) = 0;\n\tif ($var(nd) =~ \"^(112|911)$\") {\n\t\t$var(nsos) = 1;\n\t}",
		"# number rule us-in\n\tif ($var(nedit) == 0 && $var(nsos) == 0 && $var(grpt) =~ \"^(carrier-a)$\" && $var(nd) =~ \"^1",
		"$var(nn) = \"\" + $(var(nd){s.substr,1,0});",
		"# number rule lab-in\n\tif ($var(nedit) == 0 && $var(nsos) == 0 && $var(grpr) =~ \"^(lab)$\" && $var(nd) =~ \"^0",
		"$var(nlen) = $var(nnl) - 2;",
		"$var(nn) = \"9\" + $(var(nd){s.substr,1,$var(nlen)}) + \"7\";",
		"$rU = $var(np) + $var(nn);",
		"$var(num) = $rU;",
		"route(RULES);",
		"# routing rule lab-911",
	} {
		i := strings.Index(body[at:], want)
		if i < 0 {
			t.Fatalf("no %q after offset %d in\n%s", want, at, body)
		}
		at += i
	}
	// the groups are worked out once, whoever asks
	if n := strings.Count(body, "route(SRC_GROUP);"); n != 1 {
		t.Errorf("route(SRC_GROUP) is called %d times", n)
	}
}

func TestOutboundNumberRulesAreOneRouteCalledFromTheTrunksTheyApplyTo(t *testing.T) {
	c := numberedByRules()
	c.NumberRules = c.NumberRules[:3] // psap-out only for psap: the other trunks have nothing to call
	f := mustRender(t, c)
	body := routeBody(t, f, "DISPATCH")
	block := func(trunk string) string {
		_, after, ok := strings.Cut(body, "\t# trunk "+trunk+"\n")
		if !ok {
			t.Fatalf("no block for trunk %s", trunk)
		}
		out, _, _ := strings.Cut(after, "\t# trunk ")
		return out
	}
	psap, spare := block("psap"), block("spare")
	call := "$var(otrunk) = \"psap\";\n\t\troute(NUM_OUT);"
	i, j := strings.Index(psap, call), strings.Index(psap, "$ru = \"sip:\" + $rU")
	if i < 0 || j < i {
		t.Errorf("trunk psap does not call the rules before it makes the Request-URI (%d, %d):\n%s", i, j, psap)
	}
	if strings.Contains(spare, "NUM_OUT") || strings.Contains(psap, "# number rule") {
		t.Errorf("rules are not in one route, or a trunk with no rule calls it:\n%s", spare)
	}
	out := routeBody(t, f, "NUM_OUT")
	for _, want := range []string{"# number rules (outbound)", "# number rule psap-out\n\tif ($var(nedit) == 0 && $var(nsos) == 0 && $var(otrunk) =~ \"^(psap)$\"", "(isflagset(2) && !isflagset(6)) || $var(nd) =~ \"^(112|911)$\""} {
		if !strings.Contains(out, want) {
			t.Errorf("route[NUM_OUT] lacks %q:\n%s", want, out)
		}
	}
}

// The script does not grow with the number of trunks.
func TestOutboundNumberRulesDoNotGrowWithTheTrunks(t *testing.T) {
	size := func(trunks int) int {
		c := numberedByRules()
		for i := range trunks {
			c.Trunks = append(c.Trunks, config.Trunk{Name: fmt.Sprintf("t%d", i), Host: fmt.Sprintf("203.0.114.%d", i+1), Port: 5060, Transport: "udp"})
		}
		return strings.Count(mustRender(t, c)["routes.cfg"], "# number rule ")
	}
	if a, b := size(2), size(20); a != b {
		t.Errorf("%d rule blocks with 2 more trunks, %d with 20", a, b)
	}
}

// A number that a rule takes is its own: when the result would be too long it is left alone, and no later rule is tried.
func TestARuleThatTakesTheNumberEndsTheStageEvenWhenItIsLeftAlone(t *testing.T) {
	c := numberedByRules()
	c.NumberRules = []config.NumberRule{
		{Name: "long", Stage: config.NumberInbound, Pattern: "5x*", AddPrefix: "1111111111111111"},
		{Name: "later", Stage: config.NumberInbound, Pattern: "5*", AddPrefix: "9"},
	}
	body := routeBody(t, mustRender(t, c), "NUM_IN")
	_, rule, _ := strings.Cut(body, "# number rule long\n")
	rule, _, _ = strings.Cut(rule, "# number rule later")
	cond, inner, _ := strings.Cut(rule, ") {\n")
	if strings.Contains(cond, "$var(nnl)") || !strings.Contains(inner, "$var(nedit) = 1;") || strings.Index(inner, "$var(nedit) = 1;") > strings.Index(inner, "$var(nnl) <=") {
		t.Errorf("the length is part of the condition, so the next rule is tried:\n%s", rule)
	}
}

// An edit that would give a number of an emergency call is not done.
func TestNumberRulesNeverMakeAnEmergencyNumber(t *testing.T) {
	body := routeBody(t, mustRender(t, numberedByRules()), "NUM_IN")
	if n := strings.Count(body+routeBody(t, mustRender(t, numberedByRules()), "NUM_OUT"), "if (!($var(nn) =~ \"^(112|911)$\")) {"); n < 4 {
		t.Errorf("%d of the rules check the result; want all of them", n)
	}
}

// A configuration without number rules is rendered as before.
func TestNoNumberRulesNoNumberScript(t *testing.T) {
	f := mustRender(t, routedByRules())
	for name, s := range f {
		if strings.Contains(s, "number rule") || strings.Contains(s, "$var(nsos)") {
			t.Errorf("%s has number rule script without rules", name)
		}
	}
}

// Without the marking of emergency calls the script has no flag to test.
func TestNumberRulesWithoutTheEmergencyClassDoNotReadTheFlag(t *testing.T) {
	c := numberedByRules()
	c.Emergency = nil
	body := routeBody(t, mustRender(t, c), "DISPATCH")
	if strings.Contains(body, "isflagset(2)") || !strings.Contains(body, "if ($var(nd) =~ \"^(911)$\") {") {
		t.Errorf("guard not as expected:\n%s", body)
	}
}

// A call that moves on to another destination starts from the number as the inbound rules left it.
func TestAMovedCallKeepsTheInboundEdit(t *testing.T) {
	c := numberedByRules()
	c.Routing = []config.RoutingRule{{Name: "two", Prefix: "9", To: []string{"psap", "spare"}}}
	body := routeBody(t, mustRender(t, c), "DISPATCH")
	at := 0
	for _, want := range []string{"route(NUM_IN);", "$var(oru) = $ru;", "route(BY_NUMBER);", "route(NUM_IN);", "$var(oru) = $ru;", "route(BY_NUMBER);"} { // and again in the last try of a marked call
		i := strings.Index(body[at:], want)
		if i < 0 {
			t.Fatalf("the call to move on is not taken after the edit: no %q after offset %d in\n%s", want, at, body)
		}
		at += i + len(want)
	}
	c.Emergency = nil
	body = routeBody(t, mustRender(t, c), "DISPATCH")
	i, j, k := strings.Index(body, "# number rule us-in"), strings.LastIndex(body, "$var(oru) = $ru;"), strings.Index(body, "$var(num) = $rU;")
	if i < 0 || j < i || k < j {
		t.Errorf("the call to move on is not taken after the edit (%d, %d, %d):\n%s", i, j, k, body)
	}
}
