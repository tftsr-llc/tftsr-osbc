// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// earlierNet is the net as it was before a call's source was tried last and marked calls followed the ordinary rules.
func earlierNet(c Config) []RoutingRule {
	numbers := c.emergencyNumbers()
	var rules []RoutingRule
	for _, r := range c.Routing {
		if !r.Parallel() && r.NamesEmergency(numbers) {
			for _, n := range numbers {
				if to := c.chain(r.To, n); r.Numbers().Match(n) && len(to) > len(r.To) {
					cp := r.clone()
					cp.Name, cp.Prefix, cp.Pattern, cp.To = netPrefix+r.Name+"-"+n, "", n, to
					if len(cp.FailoverOn) == 0 {
						cp.FailoverOn = slices.Clone(EmergencyFailoverReplies)
					}
					rules = append(rules, cp)
				}
			}
		}
		rules = append(rules, r.clone())
	}
	for _, n := range numbers {
		rules = append(rules, RoutingRule{Name: netPrefix + n, Pattern: n, To: c.chain(nil, n), FailoverOn: slices.Clone(EmergencyFailoverReplies)})
	}
	return rules
}

// without is the net with the rules left out that only a call from a trunk nobody wrote a place for, or a marked call, comes to.
func without(rules []RoutingRule) (kept []RoutingRule, added int) {
	for _, r := range rules {
		if r.Marked() || (strings.HasPrefix(r.Name, netPrefix) && strings.Contains(r.Name, "-from-")) {
			added++
		} else {
			kept = append(kept, r)
		}
	}
	return kept, added
}

// Everything else the script is made of is as it was, so a configuration that gets none of the added rules has the script it had.
func TestTheNetOnlyAddsRules(t *testing.T) {
	randomConfigs(t, func(c Config) {
		kept, _ := without(c.WithEmergencyNet().Routing)
		if want := earlierNet(c); !reflect.DeepEqual(kept, want) {
			t.Fatalf("got  %+v\nwant %+v\n%s", kept, want, text(c))
		}
	})
}

func TestTheExamplesThatTheChangeDoesNotTouchGetNoRule(t *testing.T) {
	files, err := filepath.Glob("testdata/plan/*.config.json")
	if err != nil || len(files) < 4 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f) //nolint:gosec // a file of this package's own test data
		if err != nil {
			t.Fatal(err)
		}
		c, err := Parse(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		check := func(what string, want int) {
			if len(c.Trunks) == 0 {
				return
			}
			kept, added := without(c.WithEmergencyNet().Routing)
			if added != want || !reflect.DeepEqual(kept, earlierNet(c)) {
				t.Errorf("%s %s: %d rules added, want %d", f, what, added, want)
			}
		}
		// nothing written for 911: each trunk that is known by its address and is not the last of the list has a rule
		check("as it is", map[string]int{"basic": 2, "multi-listener": 1}[strings.TrimSuffix(filepath.Base(f), ".config.json")])
		// what the operator writes for the calls of everybody is followed
		if len(c.Trunks) > 0 {
			c.Trunks = c.Trunks[:min(2, len(c.Trunks))]
			c.Routes = []Route{{Name: "sos", Prefix: "911", Trunk: c.Trunks[0].Name}}
			check("with a route for 911 and two trunks", 0)
		}
	}
}
