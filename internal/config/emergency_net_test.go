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
	if len(n.Routing) != 3 {
		t.Errorf("only the catch-all is added: %+v", n.Routing)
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
	for _, w := range c.Warnings() {
		found = found || (strings.Contains(w.Text, `"b"`) && strings.Contains(w.Text, "codecs"))
	}
	if !found {
		t.Errorf("the trunk left out is a warning: %v", c.Warnings())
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
	if w := c.Warnings(); len(w) != 1 || !strings.Contains(w[0].Text, "911") || !strings.Contains(w[0].Text, "safety net") {
		t.Errorf("no route for 911: %v", w)
	}
	c.Routes = []Route{{Name: "sos", Prefix: "911", Trunk: "a"}}
	if w := c.Warnings(); len(w) != 0 {
		t.Errorf("a route for 911: %v", w)
	}
	c.Routes = []Route{{Name: "all", Prefix: "9", Trunk: "a"}}
	if w := c.Warnings(); len(w) != 0 {
		t.Errorf("a route whose prefix 911 starts with is one: %v", w)
	}
	c.Routes = []Route{{Name: "uk", Prefix: "44", Trunk: "a"}}
	if w := c.Warnings(); len(w) != 1 {
		t.Errorf("an unrelated route: %v", w)
	}
	c.Routes = nil
	c.Routing = []RoutingRule{{Name: "sos", FromTrunks: []string{"a"}, Prefix: "911", To: []string{"b"}}}
	if w := c.Warnings(); len(w) != 0 {
		t.Errorf("a rule for 911 (even one limited to a trunk): %v", w)
	}
}

func TestWarnsOnceForEachConfiguredNumberWithNoRoute(t *testing.T) {
	c := three()
	c.Routes = []Route{{Name: "sos", Prefix: "911", Trunk: "a"}}
	c.Emergency = &Emergency{Numbers: []string{"112"}}
	w := c.Warnings()
	if got := codes(w); !slices.Equal(got, []string{WarnEmergencyNoRoute, WarnEmergencyBack}) || !strings.Contains(w[0].Text, "112") || strings.Contains(w[0].Text, "911") {
		t.Errorf("%v", w)
	}
}
