// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// routed is classified() with two routing rules over the two trunks of valid().
func routed() Config {
	c := classified()
	c.Routing = []RoutingRule{
		{Name: "esinet-911", FromRules: []string{"esinet"}, Prefix: "911", To: []string{c.Trunks[1].Name}},
		{Name: "from-first", FromTrunks: []string{c.Trunks[0].Name}, To: []string{c.Trunks[1].Name}},
	}
	return c
}

func TestRoutingRulesPass(t *testing.T) {
	if err := routed().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestRoutingRulesAloneNeedNoRoutes(t *testing.T) {
	c := routed()
	c.Routes = nil
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestRoutingRulesRejected(t *testing.T) {
	cases := map[string]struct {
		change func(*Config)
		want   string
	}{
		"no name":        {func(c *Config) { c.Routing[0].Name = "" }, "name"},
		"name injection": {func(c *Config) { c.Routing[0].Name = `a"; exit; "` }, "name"},
		"duplicate name": {func(c *Config) { c.Routing[1].Name = "esinet-911" }, "duplicate"},
		"nothing to match": {func(c *Config) {
			c.Routing[1].FromTrunks = nil
		}, "prefix, from_trunks or from_rules"},
		"prefix not digits":   {func(c *Config) { c.Routing[0].Prefix = "+911" }, "digits"},
		"prefix injection":    {func(c *Config) { c.Routing[0].Prefix = `9") {exit;}` }, "digits"},
		"prefix too long":     {func(c *Config) { c.Routing[0].Prefix = strings.Repeat("9", 33) }, "digits"},
		"no destination":      {func(c *Config) { c.Routing[0].To = nil }, "one destination"},
		"two destinations":    {func(c *Config) { c.Routing[0].To = []string{c.Trunks[0].Name, c.Trunks[1].Name} }, "one destination"},
		"unknown destination": {func(c *Config) { c.Routing[0].To = []string{"nowhere"} }, "unknown trunk"},
		"unknown from trunk":  {func(c *Config) { c.Routing[1].FromTrunks = []string{"nowhere"} }, "unknown trunk"},
		"unknown from rule":   {func(c *Config) { c.Routing[0].FromRules = []string{"nothing"} }, "unknown classification rule"},
		"from a reject rule":  {func(c *Config) { c.Routing[0].FromRules = []string{"block-lab"} }, "rejects"},
		"from trunk twice": {func(c *Config) {
			c.Routing[1].FromTrunks = []string{c.Trunks[0].Name, c.Trunks[0].Name}
		}, "twice"},
		"from rule twice": {func(c *Config) { c.Routing[0].FromRules = []string{"esinet", "esinet"} }, "twice"},
		// the source of a call is its address: a trunk that cannot be told apart by it cannot be selected on
		"from a host name trunk without sources": {func(c *Config) {
			c.Trunks[0].Host, c.Trunks[0].Sources = "pbx.example.com", nil
		}, "cannot be told apart"},
		"from a trunk that shares its address": {func(c *Config) {
			twin := c.Trunks[0]
			twin.Name, twin.Port = "twin", twin.Port+1
			c.Trunks = append(c.Trunks, twin)
		}, "cannot be told apart"},
		"too many rules": {func(c *Config) {
			c.Routing = nil
			for i := range MaxRoutingRules + 1 {
				c.Routing = append(c.Routing, RoutingRule{Name: fmt.Sprintf("r%d", i), Prefix: fmt.Sprintf("%04d", i), To: []string{c.Trunks[0].Name}})
			}
		}, "more than"},
		// shadowing: a rule that can never be reached is a mistake
		"same rule again": {func(c *Config) {
			again := c.Routing[0]
			again.Name = "again"
			c.Routing = append(c.Routing, again)
		}, "never"},
		"longer prefix after a shorter one": {func(c *Config) {
			c.Routing = []RoutingRule{
				{Name: "a", Prefix: "51", To: []string{c.Trunks[0].Name}},
				{Name: "b", FromRules: []string{"esinet"}, Prefix: "511", To: []string{c.Trunks[1].Name}},
			}
		}, "never"},
		"any number after any number": {func(c *Config) {
			c.Routing = append(c.Routing, RoutingRule{Name: "late", FromTrunks: []string{c.Trunks[0].Name}, Prefix: "5", To: []string{c.Trunks[0].Name}})
		}, "never"},
		"sources covered by two earlier rules": {func(c *Config) {
			c.Routing = []RoutingRule{
				{Name: "a", FromTrunks: []string{c.Trunks[0].Name}, Prefix: "1", To: []string{c.Trunks[1].Name}},
				{Name: "b", FromRules: []string{"esinet"}, Prefix: "1", To: []string{c.Trunks[1].Name}},
				{Name: "c", FromTrunks: []string{c.Trunks[0].Name}, FromRules: []string{"esinet"}, Prefix: "12", To: []string{c.Trunks[1].Name}},
			}
		}, "never"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := routed()
			tc.change(&c)
			err := c.Validate()
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Validate() = %v, want an invalid-configuration error naming %q", err, tc.want)
			}
		})
	}
}

// A trunk is known by its address, whichever rule admitted the call: a rule that also takes the address does not stop from_trunks.
func TestATrunkAClassificationRuleAlsoTakesCanBeNamed(t *testing.T) {
	c := routed()
	c.Classification = append(c.Classification, ClassificationRule{Name: "carrier", Action: ClassAllow, Sources: []string{c.Trunks[0].Host}})
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

// A rule whose prefix does not name an emergency number never takes an emergency call, so it cannot make a rule that does unreachable.
func TestARuleForAnEmergencyNumberCanFollowACatchAll(t *testing.T) {
	for number, emergency := range map[string]*Emergency{"911": nil, "112": {Numbers: []string{"112"}}} {
		c := routed()
		c.Emergency = emergency
		c.Routing = []RoutingRule{
			{Name: "all", FromTrunks: []string{c.Trunks[0].Name}, To: []string{c.Trunks[1].Name}},
			{Name: "sos", FromTrunks: []string{c.Trunks[0].Name}, Prefix: number, To: []string{c.Trunks[0].Name}},
		}
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", number, err)
		}
	}
}

// The numbers the rules must leave alone unless they name them: 911 whatever is configured, and the configured ones.
func TestTheEmergencyNumbersOfThePlan(t *testing.T) {
	c := routed()
	if got := c.Plan().EmergencyNumbers; !slices.Equal(got, []string{"911"}) {
		t.Errorf("%q", got)
	}
	c.Emergency = &Emergency{Numbers: []string{"112", "911"}}
	if got := c.Plan().EmergencyNumbers; !slices.Equal(got, []string{"112", "911"}) {
		t.Errorf("%q", got)
	}
	c.Routing = nil
	if got := c.Plan().EmergencyNumbers; got != nil {
		t.Errorf("without rules: %q", got)
	}
}

// The model keeps the explicit rules, in the order written, apart from the compiled prefix table.
func TestRoutingRulesInThePlan(t *testing.T) {
	c := routed()
	p := c.Plan()
	if len(p.Rules) != 2 || p.Rules[0].Name != "esinet-911" || p.Rules[1].Name != "from-first" {
		t.Fatalf("rules %+v", p.Rules)
	}
	if !slices.Equal(p.Rules[0].FromRules, []string{"esinet"}) || !slices.Equal(p.Rules[1].FromTrunks, []string{c.Trunks[0].Name}) {
		t.Errorf("sources %+v", p.Rules)
	}
	if len(p.Routing) != len(c.Routes) {
		t.Errorf("compiled routes %+v", p.Routing)
	}
	p.Rules[0].To[0], p.Rules[0].FromRules[0] = "x", "x"
	if c.Routing[0].To[0] == "x" || c.Routing[0].FromRules[0] == "x" {
		t.Error("the plan shares memory with the configuration")
	}
}

func TestRoutingRulesAreSharedByThePair(t *testing.T) {
	c := routed()
	s, _, err := Split(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Routing) != 2 {
		t.Errorf("shared routing %+v", s.Routing)
	}
}
