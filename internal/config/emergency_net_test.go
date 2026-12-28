// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// three is a configuration with three plain UDP trunks a, b and c and no routes.
func three() Config {
	c := valid()
	c.TLSContexts, c.Listen.TLSPort, c.Listen.TLSContext = nil, 0, ""
	c.Trunks = []Trunk{
		{Name: "a", Host: "203.0.113.1", Port: 5060, Transport: "udp"},
		{Name: "b", Host: "203.0.113.2", Port: 5060, Transport: "udp"},
		{Name: "c", Host: "203.0.113.3", Port: 5060, Transport: "udp"},
	}
	c.Routes = nil
	return c
}

func ruleNamed(c Config, name string) (RoutingRule, int) {
	i := slices.IndexFunc(c.Routing, func(r RoutingRule) bool { return r.Name == name })
	if i < 0 {
		return RoutingRule{}, -1
	}
	return c.Routing[i], i
}

func TestAConfigThatAdmitsCallsButHasNoTrunkIsRefusedBecauseNothingCouldCarry911(t *testing.T) {
	c := three()
	c.Trunks, c.Routes = nil, nil
	if err := c.Validate(); err != nil {
		t.Fatalf("the empty document of a node not yet set up takes no call and passes: %v", err)
	}
	c.Security.AllowedSources = []string{"198.51.100.0/24"}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "911") {
		t.Fatalf("a configuration that admits calls and has no trunk must be refused, naming the emergency number: %v", err)
	}
}

func TestTheNetSendsAnEmergencyNumberNobodyRoutesToEveryTrunk(t *testing.T) {
	c := three()
	n := c.WithEmergencyNet()
	r, i := ruleNamed(n, "emergency-net-911")
	if i != len(n.Routing)-1 {
		t.Fatalf("the catch-all must be the last rule, it is at %d of %d", i, len(n.Routing))
	}
	if r.Pattern != "911" || len(r.FromTrunks)+len(r.FromRules) != 0 || !slices.Equal(r.To, []string{"a", "b", "c"}) {
		t.Errorf("catch-all: %+v", r)
	}
	if len(r.FailoverOn) == 0 {
		t.Errorf("the catch-all names the replies that move a call on: %+v", r)
	}
	if len(c.Routing) != 0 {
		t.Error("WithEmergencyNet must not change the receiver")
	}
}

func TestTheNetPrefersWhatTheRoutesAndRulesNameThenTheRest(t *testing.T) {
	c := three()
	c.Routes = []Route{{Name: "sos", Prefix: "911", Trunk: "c"}, {Name: "any", Prefix: "9", Trunk: "b"}}
	r, _ := ruleNamed(c.WithEmergencyNet(), "emergency-net-911")
	if !slices.Equal(r.To, []string{"c", "b", "a"}) {
		t.Errorf("the longest route first, then the shorter, then the others: %v", r.To)
	}
}

func TestARuleLimitedToOneTrunkCannotMakeAnotherTrunksCallFail(t *testing.T) {
	c := three()
	c.Routing = []RoutingRule{{Name: "only-a", FromTrunks: []string{"a"}, Prefix: "911", To: []string{"c"}}}
	n := c.WithEmergencyNet()
	// the rule is kept, and takes the number first for a, with the others behind its destination
	cp, ci := ruleNamed(n, "emergency-net-only-a-911")
	_, oi := ruleNamed(n, "only-a")
	if ci < 0 || ci >= oi {
		t.Fatalf("the exact copy of the rule must come before the rule: copy at %d, rule at %d", ci, oi)
	}
	if !slices.Equal(cp.To, []string{"c", "a", "b"}) || !slices.Equal(cp.FromTrunks, []string{"a"}) || cp.Pattern != "911" {
		t.Errorf("copy: %+v", cp)
	}
	r, _ := ruleNamed(n, "emergency-net-911")
	if len(r.FromTrunks) != 0 || !slices.Equal(r.To, []string{"c", "a", "b"}) {
		t.Errorf("a call from b or anywhere else must still be routed, first to what the rule names: %+v", r)
	}
}

func TestARuleKeepsItsOwnRepliesAndRecordMarkOnTheCopy(t *testing.T) {
	c := three()
	c.Routing = []RoutingRule{{Name: "r", Prefix: "911", To: []string{"b", "c"}, FailoverOn: []int{480}, Record: true}}
	cp, _ := ruleNamed(c.WithEmergencyNet(), "emergency-net-r-911")
	if !slices.Equal(cp.FailoverOn, []int{480}) || !cp.Record || !slices.Equal(cp.To, []string{"b", "c", "a"}) {
		t.Errorf("copy: %+v", cp)
	}
}

func TestARuleForOtherNumbersIsLeftAlone(t *testing.T) {
	c := three()
	c.Routing = []RoutingRule{{Name: "uk", Prefix: "44", To: []string{"b"}}, {Name: "nine", Prefix: "9", To: []string{"b"}}}
	n := c.WithEmergencyNet()
	if n.Routing[0].Name != "uk" || n.Routing[1].Name != "nine" || slices.ContainsFunc(n.Routing[2:], func(r RoutingRule) bool { return r.Pattern != "911" }) {
		t.Errorf("only the rules for 911 are added: %+v", n.Routing)
	}
}

func TestEveryConfiguredEmergencyNumberHasACatchAll(t *testing.T) {
	c := three()
	c.Emergency = &Emergency{Numbers: []string{"112"}}
	n := c.WithEmergencyNet()
	for _, name := range []string{"emergency-net-911", "emergency-net-112"} {
		if _, i := ruleNamed(n, name); i < 0 {
			t.Errorf("no %s", name)
		}
	}
}

func TestATrunkThatCannotShareTheMediaIsLeftOutOfAChain(t *testing.T) {
	c := three()
	c.Trunks[1].AllowedCodecs = []string{"PCMU"}
	r, _ := ruleNamed(c.WithEmergencyNet(), "emergency-net-911")
	if !slices.Equal(r.To, []string{"a", "c"}) {
		t.Errorf("a call that moves on keeps its media session: %v", r.To)
	}
	found := false
	for _, w := range routingWarnings(c) {
		found = found || (strings.Contains(w.Text, `"b"`) && strings.Contains(w.Text, "codecs"))
	}
	if !found {
		t.Errorf("the trunk left out is a warning: %v", routingWarnings(c))
	}
}

func TestAChainHasAtMostMaxEmergencyChainTrunks(t *testing.T) {
	c := three()
	c.Trunks = nil
	for i := range MaxEmergencyChain + 3 {
		c.Trunks = append(c.Trunks, Trunk{Name: fmt.Sprintf("t%d", i), Host: fmt.Sprintf("203.0.113.%d", i+1), Port: 5060, Transport: "udp"})
	}
	r, _ := ruleNamed(c.WithEmergencyNet(), "emergency-net-911")
	if len(r.To) != MaxEmergencyChain {
		t.Errorf("%d trunks in the chain, want %d", len(r.To), MaxEmergencyChain)
	}
}

func TestTheNetIsAddedOnceAndKeepsTheRulesValidatingTheSameWay(t *testing.T) {
	c := three()
	c.Routing = []RoutingRule{{Name: "r", Prefix: "911", To: []string{"b"}}}
	once := c.WithEmergencyNet()
	twice := once.WithEmergencyNet()
	if len(once.Routing) != len(twice.Routing) {
		t.Errorf("a second application adds %d rules", len(twice.Routing)-len(once.Routing))
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestWarnsWhenNoEmergencyRouteIsWritten(t *testing.T) {
	c := three()
	if w := routingWarnings(c); len(w) != 1 || !strings.Contains(w[0].Text, "911") || !strings.Contains(w[0].Text, "safety net") {
		t.Errorf("no route for 911: %v", w)
	}
	c.Routes = []Route{{Name: "sos", Prefix: "911", Trunk: "a"}}
	if w := routingWarnings(c); len(w) != 0 {
		t.Errorf("a route for 911: %v", w)
	}
	c.Routes = []Route{{Name: "all", Prefix: "9", Trunk: "a"}}
	if w := routingWarnings(c); len(w) != 0 {
		t.Errorf("a route whose prefix 911 starts with is one: %v", w)
	}
	c.Routes = []Route{{Name: "uk", Prefix: "44", Trunk: "a"}}
	if w := routingWarnings(c); len(w) != 1 {
		t.Errorf("an unrelated route: %v", w)
	}
	c.Routes = nil
	c.Routing = []RoutingRule{{Name: "sos", FromTrunks: []string{"a"}, Prefix: "911", To: []string{"b"}}}
	if w := routingWarnings(c); len(w) != 0 {
		t.Errorf("a rule for 911 (even one limited to a trunk): %v", w)
	}
}

func TestWarnsOnceForEachConfiguredNumberWithNoRoute(t *testing.T) {
	c := three()
	c.Routes = []Route{{Name: "sos", Prefix: "911", Trunk: "a"}}
	c.Emergency = &Emergency{Numbers: []string{"112"}}
	w := routingWarnings(c)
	if got := codes(w); !slices.Equal(got, []string{WarnEmergencyNoRoute, WarnEmergencyBack}) || !strings.Contains(w[0].Text, "112") || strings.Contains(w[0].Text, "911") {
		t.Errorf("%v", w)
	}
}

// firstTaker is where a call to n from a trunk goes: the first rule of the net that is written for n and takes calls from there.
func firstTaker(c Config, from, n string) []string {
	for _, r := range c.WithEmergencyNet().Routing {
		if !r.marked && r.Pattern == n && (len(r.FromTrunks) == 0 || slices.Contains(r.FromTrunks, from)) {
			return r.To
		}
	}
	return nil
}

func TestACallNobodyRoutesGoesBackToItsSourceLast(t *testing.T) {
	c := three()
	for from, want := range map[string][]string{"a": {"b", "c", "a"}, "b": {"a", "c", "b"}, "c": {"a", "b", "c"}, "nobody": {"a", "b", "c"}} {
		if got := firstTaker(c, from, "911"); !slices.Equal(got, want) {
			t.Errorf("from %s: %v, want %v", from, got, want)
		}
	}
	// a rule for the calls of another trunk names c, but a call from c is not one of them
	c.Routing = []RoutingRule{{Name: "only-a", FromTrunks: []string{"a"}, Prefix: "911", To: []string{"c"}}}
	if got := firstTaker(c, "c", "911"); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Errorf("a call from c no rule takes: %v", got)
	}
	if _, i := ruleNamed(c.WithEmergencyNet(), "emergency-net-911"); i != len(c.WithEmergencyNet().Routing)-1 {
		t.Error("the rule with no limit is the last")
	}
}

func TestWhatTheOperatorWroteKeepsItsPlaceForItsOwnSource(t *testing.T) {
	c := three()
	c.Routes = []Route{{Name: "sos", Prefix: "911", Trunk: "b"}}
	for from, want := range map[string][]string{"a": {"b", "c", "a"}, "b": {"b", "a", "c"}, "c": {"b", "a", "c"}} {
		if got := firstTaker(c, from, "911"); !slices.Equal(got, want) {
			t.Errorf("from %s with a route to b: %v, want %v", from, got, want)
		}
	}
	c.Routes = nil
	c.Routing = []RoutingRule{{Name: "sos", Prefix: "911", To: []string{"b"}}}
	if got := firstTaker(c, "b", "911"); !slices.Equal(got, []string{"b", "a", "c"}) {
		t.Errorf("a rule that is written is followed as written: %v", got)
	}
}

func TestASourceThatCannotBeToldApartChangesNothing(t *testing.T) {
	c := three()
	c.Trunks[1].Host = c.Trunks[0].Host
	c.Trunks[1].Port = 5070
	c.Trunks[2].Host = "c.example.com"
	if n := c.WithEmergencyNet(); len(n.Routing) != 1 || !slices.Equal(n.Routing[0].To, []string{"a", "b", "c"}) {
		t.Errorf("%+v", n.Routing)
	}
}

func TestMovingTheSourceLastLosesNoOtherTrunk(t *testing.T) {
	c := three()
	c.Trunks[1].AllowedCodecs = []string{"PCMU"} // b cannot follow a or c
	if got := firstTaker(c, "a", "911"); !slices.Equal(got, []string{"c", "a"}) {
		t.Errorf("c worked before and still does: %v", got)
	}
	// a is alone with its media: the others are tried, and a itself cannot follow them
	c = three()
	c.Trunks[0].AllowedCodecs = []string{"PCMU"}
	if got := firstTaker(c, "a", "911"); !slices.Equal(got, []string{"b", "c"}) {
		t.Errorf("another trunk is tried before a, which cannot follow: %v", got)
	}
	c.Trunks = c.Trunks[:1]
	if got := firstTaker(c, "a", "911"); !slices.Equal(got, []string{"a"}) {
		t.Errorf("the only trunk stays: %v", got)
	}
}

func TestAFullChainKeepsTheTrunksItHad(t *testing.T) {
	c := three()
	c.Trunks = nil
	for i := range MaxEmergencyChain + 3 {
		c.Trunks = append(c.Trunks, Trunk{Name: fmt.Sprintf("t%d", i), Host: fmt.Sprintf("203.0.113.%d", i+1), Port: 5060, Transport: "udp"})
	}
	got := firstTaker(c, "t0", "911")
	if len(got) != MaxEmergencyChain || got[0] != "t1" || got[len(got)-1] != "t0" {
		t.Errorf("%v", got)
	}
	if n := len(c.WithEmergencyNet().Routing); n != MaxEmergencyChain {
		t.Errorf("%d rules: one for each trunk that is not the last of the list, and the one with no limit", n)
	}
}

func TestAMarkedCallMayFollowTheRulesOfAnOrdinaryOne(t *testing.T) {
	c := three()
	c.Routing = []RoutingRule{
		{Name: "all", FromTrunks: []string{"a"}, To: []string{"b", "c"}, FailoverOn: []int{503}, Record: true},
		{Name: "ring", Prefix: "15", To: []string{"b", "c"}, Mode: RoutingParallel},
		{Name: "sos", Prefix: "911", To: []string{"b"}},
	}
	if slices.ContainsFunc(c.WithEmergencyNet().Routing, func(r RoutingRule) bool { return r.marked }) {
		t.Error("without the emergency section no call is marked")
	}
	c.Emergency = &Emergency{}
	var marked []RoutingRule
	for _, r := range c.WithEmergencyNet().Routing {
		if r.marked {
			marked = append(marked, r)
		}
	}
	if len(marked) != 2 {
		t.Fatalf("one for each rule that is not written for an emergency number: %+v", marked)
	}
	if r := marked[0]; !slices.Equal(r.FromTrunks, []string{"a"}) || !slices.Equal(r.To, []string{"b", "c"}) || !slices.Equal(r.FailoverOn, []int{503}) || !r.Record {
		t.Errorf("the rule as it is written: %+v", r)
	}
	if r := marked[1]; r.Parallel() || !slices.Equal(r.To, []string{"b", "c"}) || !slices.Equal(r.FailoverOn, EmergencyFailoverReplies) {
		t.Errorf("an emergency call is tried on one trunk after another: %+v", r)
	}
}
