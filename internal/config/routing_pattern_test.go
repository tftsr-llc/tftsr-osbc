// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"errors"
	"strings"
	"testing"
)

// patterned is routed() with rules written as patterns.
func patterned(rules ...RoutingRule) Config {
	c := routed()
	for i := range rules {
		if rules[i].To == nil {
			rules[i].To = []string{c.Trunks[1].Name}
		}
	}
	c.Routing = rules
	return c
}

func TestARoutingPatternPasses(t *testing.T) {
	for name, rules := range map[string][]RoutingRule{
		"a pattern alone":                   {{Name: "n11", Pattern: "[2-9]11"}},
		"a narrower one first":              {{Name: "a", Pattern: "1555xxxxxxx"}, {Name: "b", Pattern: "1555*"}},
		"another length after":              {{Name: "a", Pattern: "1xxx"}, {Name: "b", Pattern: "1xxxx"}},
		"911 after a pattern that reads it": {{Name: "a", Pattern: "xxx"}, {Name: "b", Pattern: "911"}},
	} {
		if err := patterned(rules...).Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestARoutingPatternIsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		rules []RoutingRule
		want  string
	}{
		"not a pattern":            {[]RoutingRule{{Name: "a", Pattern: `9") {exit;}`}}, "number pattern"},
		"with a prefix too":        {[]RoutingRule{{Name: "a", Prefix: "1", Pattern: "1*"}}, "prefix or a pattern"},
		"never reached":            {[]RoutingRule{{Name: "a", Pattern: "1xx"}, {Name: "b", Pattern: "155"}}, "never"},
		"prefix after all":         {[]RoutingRule{{Name: "a", Pattern: "*"}, {Name: "b", Prefix: "1"}}, "never"},
		"pattern after its prefix": {[]RoutingRule{{Name: "a", Prefix: "15"}, {Name: "b", Pattern: "15xx"}}, "never"},
	} {
		err := patterned(tc.rules...).Validate()
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an invalid-configuration error naming %q", name, err, tc.want)
		}
	}
}

// Only a pattern written for an emergency number, digit for digit, takes calls for it.
func TestAPatternNamesAnEmergencyNumber(t *testing.T) {
	for pattern, want := range map[string]bool{"911": true, "911*": true, "91x": false, "xxx": false, "*": false} {
		if got := (RoutingRule{Pattern: pattern}).NamesEmergency([]string{"911"}); got != want {
			t.Errorf("%q: %v, want %v", pattern, got, want)
		}
	}
}

// The numbers of a rule, as the script tests them.
func TestTheNumbersOfARule(t *testing.T) {
	for _, tc := range []struct {
		rule RoutingRule
		want string
	}{
		{RoutingRule{}, "^[0-9]+$"},
		{RoutingRule{Prefix: "311"}, "^311[0-9]*$"},
		{RoutingRule{Pattern: "[2-9]11"}, "^[23456789]11$"},
	} {
		if got := tc.rule.Numbers().Regexp(); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.rule, got, tc.want)
		}
	}
}
