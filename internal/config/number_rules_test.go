// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"errors"
	"strings"
	"testing"
)

// numbered is routed() with number rules.
func numbered(rules ...NumberRule) Config {
	c := routed()
	c.NumberRules = rules
	return c
}

func TestNumberRulesPass(t *testing.T) {
	c := routed()
	first, second := c.Trunks[0].Name, c.Trunks[1].Name
	for name, rules := range map[string][]NumberRule{
		"strip a leading 1":                   {{Name: "us", Stage: "inbound", Pattern: "1xxxxxxxxxx", RemoveLeft: 1}},
		"add a prefix":                        {{Name: "us", Stage: "inbound", Pattern: "xxxxxxxxxx", AddPrefix: "1"}},
		"every operation":                     {{Name: "all", Stage: "inbound", Pattern: "0xxxxxxx*", RemoveLeft: 1, RemoveRight: 1, AddPrefix: "9", AddSuffix: "7"}},
		"by source":                           {{Name: "a", Stage: "inbound", FromTrunks: []string{first}, Pattern: "1xxxx", RemoveLeft: 1}},
		"by classification rule":              {{Name: "a", Stage: "inbound", FromRules: []string{"esinet"}, Pattern: "1xxxx", RemoveLeft: 1}},
		"outbound for a trunk":                {{Name: "o", Stage: "outbound", ToTrunks: []string{second}, Pattern: "xxxxxxxxxx", AddPrefix: "1"}},
		"outbound for all":                    {{Name: "o", Stage: "outbound", Pattern: "xxxxxxxxxx", AddPrefix: "1"}},
		"two stages":                          {{Name: "i", Stage: "inbound", Pattern: "1xxxx", RemoveLeft: 1}, {Name: "o", Stage: "outbound", Pattern: "xxx", AddPrefix: "1"}},
		"a narrower one first":                {{Name: "a", Stage: "inbound", Pattern: "1555xxxx", RemoveLeft: 1}, {Name: "b", Stage: "inbound", Pattern: "1xxxxxxx", RemoveLeft: 2}},
		"strip a 9 where 911 cannot come out": {{Name: "a", Stage: "inbound", Pattern: "9[0-8]x*", RemoveLeft: 1}, {Name: "b", Stage: "inbound", Pattern: "9xxxxxxx*", RemoveLeft: 1}},
		"too short to be 911":                 {{Name: "a", Stage: "inbound", Pattern: "9xxxxxxxx", RemoveLeft: 1, AddPrefix: "1"}},
		"a pattern of any":                    {{Name: "p", Stage: "inbound", Pattern: "*", AddPrefix: "1"}},
		"the same name apart":                 {{Name: "a", Stage: "inbound", Pattern: "1x", RemoveLeft: 1}, {Name: "b", Stage: "outbound", Pattern: "1x", RemoveLeft: 1}},
	} {
		if err := numbered(rules...).Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNumberRulesRefused(t *testing.T) {
	c := routed()
	first := c.Trunks[0].Name
	for name, tc := range map[string]struct {
		rules []NumberRule
		want  string
	}{
		"no name":              {[]NumberRule{{Stage: "inbound", Pattern: "1x", RemoveLeft: 1}}, "name"},
		"name injection":       {[]NumberRule{{Name: `a"; exit; "`, Stage: "inbound", Pattern: "1x", RemoveLeft: 1}}, "name"},
		"duplicate name":       {[]NumberRule{{Name: "a", Stage: "inbound", Pattern: "1x", RemoveLeft: 1}, {Name: "a", Stage: "inbound", Pattern: "2x", RemoveLeft: 1}}, "duplicate"},
		"no stage":             {[]NumberRule{{Name: "a", Pattern: "1x", RemoveLeft: 1}}, "stage"},
		"a stage that is none": {[]NumberRule{{Name: "a", Stage: "sideways", Pattern: "1x", RemoveLeft: 1}}, "stage"},
		"no pattern":           {[]NumberRule{{Name: "a", Stage: "inbound", RemoveLeft: 1}}, "pattern"},
		"not a pattern":        {[]NumberRule{{Name: "a", Stage: "inbound", Pattern: `9") {exit;}`, RemoveLeft: 1}}, "number pattern"},
		"does nothing":         {[]NumberRule{{Name: "a", Stage: "inbound", Pattern: "1x"}}, "remove or add"},
		"prefix not digits":    {[]NumberRule{{Name: "a", Stage: "inbound", Pattern: "1x", AddPrefix: `1"`}}, "digits"},
		"suffix too long":      {[]NumberRule{{Name: "a", Stage: "inbound", Pattern: "1x", AddSuffix: strings.Repeat("1", 17)}}, "digits"},
		"removes everything":   {[]NumberRule{{Name: "a", Stage: "inbound", Pattern: "1x", RemoveLeft: 2}}, "shortest"},
		"cuts two to none":     {[]NumberRule{{Name: "a", Stage: "inbound", Pattern: "1xx", RemoveLeft: 2, RemoveRight: 1}}, "shortest"},
		"cuts what any may be": {[]NumberRule{{Name: "a", Stage: "inbound", Pattern: "*", RemoveLeft: 1}}, "shortest"},
		"unknown from trunk":   {[]NumberRule{{Name: "a", Stage: "inbound", FromTrunks: []string{"nowhere"}, Pattern: "1x", RemoveLeft: 1}}, "unknown trunk"},
		"unknown from rule":    {[]NumberRule{{Name: "a", Stage: "inbound", FromRules: []string{"nothing"}, Pattern: "1x", RemoveLeft: 1}}, "unknown classification rule"},
		"unknown to trunk":     {[]NumberRule{{Name: "a", Stage: "outbound", ToTrunks: []string{"nowhere"}, Pattern: "1x", RemoveLeft: 1}}, "unknown trunk"},
		"outbound by source":   {[]NumberRule{{Name: "a", Stage: "outbound", FromTrunks: []string{first}, Pattern: "1x", RemoveLeft: 1}}, "inbound"},
		"inbound to a trunk":   {[]NumberRule{{Name: "a", Stage: "inbound", ToTrunks: []string{first}, Pattern: "1x", RemoveLeft: 1}}, "outbound"},
		"never reached":        {[]NumberRule{{Name: "a", Stage: "inbound", Pattern: "1xx", RemoveLeft: 1}, {Name: "b", Stage: "inbound", Pattern: "155", RemoveLeft: 1}}, "never"},
		"a trunk twice":        {[]NumberRule{{Name: "a", Stage: "outbound", ToTrunks: []string{first, first}, Pattern: "1x", RemoveLeft: 1}}, "twice"},
		"too many rules":       {manyNumberRules(MaxNumberRules + 1), "more than"},
		// the number of an emergency call is never edited
		"911":          {[]NumberRule{{Name: "a", Stage: "inbound", Pattern: "911", AddPrefix: "1"}}, "emergency"},
		"911 and more": {[]NumberRule{{Name: "a", Stage: "inbound", Pattern: "911*", RemoveLeft: 0, AddSuffix: "1"}}, "emergency"},
		// an edit that would make a number of an emergency call would be left undone at the call, so the rule is refused for it
		"strip a 9 and dial 911": {[]NumberRule{{Name: "a", Stage: "inbound", Pattern: "9xx*", RemoveLeft: 1}}, "emergency"},
		"add a 1 to 91":          {[]NumberRule{{Name: "a", Stage: "outbound", Pattern: "91", AddSuffix: "1"}}, "emergency"},
		"remove the end of 9119": {[]NumberRule{{Name: "a", Stage: "inbound", Pattern: "119", RemoveRight: 1, AddPrefix: "9"}}, "emergency"},
		"911 outbound":           {[]NumberRule{{Name: "a", Stage: "outbound", Pattern: "911", AddPrefix: "1"}}, "emergency"},
	} {
		err := numbered(tc.rules...).Validate()
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an invalid-configuration error naming %q", name, err, tc.want)
		}
	}
}

func manyNumberRules(n int) []NumberRule {
	var out []NumberRule
	for i := range n {
		out = append(out, NumberRule{Name: "r" + strings.Repeat("a", i%5) + string(rune('a'+i/5%26)) + string(rune('a'+i/130)), Stage: "inbound", Pattern: "1" + strings.Repeat("x", i%20+1), AddSuffix: "1"})
	}
	return out
}

// An emergency number configured by the operator is protected as 911 is.
func TestNumberRulesLeaveConfiguredEmergencyNumbersAlone(t *testing.T) {
	c := numbered(NumberRule{Name: "a", Stage: "inbound", Pattern: "112", AddPrefix: "1"})
	if err := c.Validate(); err != nil {
		t.Fatalf("112 is not an emergency number here: %v", err)
	}
	c.Emergency = &Emergency{Numbers: []string{"112"}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "emergency") {
		t.Fatalf("a rule for a configured emergency number: %v", err)
	}
}
