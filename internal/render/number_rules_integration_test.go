// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/numpattern"
)

// liveNumberRules: every call goes to "carrier-a" by a rule that takes any number (an emergency call goes by the route table, which also leads there),
// so the user part the trunk is sent is what the number rules made of the number. The attacker (127.0.0.1) is admitted by the classification rule
// "lab"; the caller is the trunk "carrier-a" by its address.
func liveNumberRules() []config.NumberRule {
	return []config.NumberRule{
		{Name: "lab-us", Stage: "inbound", FromRules: []string{"lab"}, Pattern: "1xxxxxxxxxx", RemoveLeft: 1},
		{Name: "zero", Stage: "inbound", Pattern: "0[0-9]xxxxx*", RemoveLeft: 2, AddPrefix: "7", AddSuffix: "9"},
		{Name: "carrier-four", Stage: "inbound", FromTrunks: []string{"carrier-a"}, Pattern: "xxxx", AddPrefix: "55"},
		{Name: "tail", Stage: "inbound", Pattern: "8xxxxxx*", RemoveRight: 2},
		{Name: "both", Stage: "inbound", Pattern: "6[1-3]xxxx", RemoveLeft: 1, RemoveRight: 1, AddPrefix: "00", AddSuffix: "11"},
		// a number that rule "long" takes and cannot lengthen is left alone: the rule after it is not tried
		{Name: "long", Stage: "inbound", Pattern: "4x*", AddPrefix: "1111111111111111"},
		{Name: "after-long", Stage: "inbound", Pattern: "4*", AddPrefix: "9"},
		{Name: "out-carrier", Stage: "outbound", ToTrunks: []string{"carrier-a"}, Pattern: "7xxxxxx*", AddSuffix: "01"},
		{Name: "out-elsewhere", Stage: "outbound", ToTrunks: []string{"elsewhere"}, Pattern: "*", AddPrefix: "6"},
		{Name: "out-any", Stage: "outbound", Pattern: "5xxxx", AddPrefix: "8"},
	}
}

// wantNumber is what the reference (numpattern) makes of a number: the first rule of the stage that takes it edits it, a number of an emergency call
// or a result that is one is left alone.
func wantNumber(rules []config.NumberRule, number string, fromLab, fromCarrier bool) string {
	plus := ""
	digits := number
	if strings.HasPrefix(number, "+") && len(number) > 1 {
		plus, digits = "+", number[1:]
	}
	emergency := []string{"911"}
	for _, stage := range []string{"inbound", "outbound"} {
		if slices.Contains(emergency, digits) {
			break
		}
	next:
		for _, r := range rules {
			if r.Stage != stage {
				continue
			}
			named := len(r.FromRules)+len(r.FromTrunks) > 0
			if stage == "inbound" && named && (!fromLab || !slices.Contains(r.FromRules, "lab")) && (!fromCarrier || !slices.Contains(r.FromTrunks, "carrier-a")) {
				continue
			}
			if stage == "outbound" && len(r.ToTrunks) > 0 && !slices.Contains(r.ToTrunks, "carrier-a") {
				continue
			}
			p, _ := numpattern.Parse(r.Pattern)
			if !p.Match(digits) {
				continue
			}
			if out, ok := r.Edit().Apply(digits); ok && !slices.Contains(emergency, out) {
				digits = out
			}
			break next
		}
	}
	return plus + digits
}

func TestNumberRulesEditLikeTheReference(t *testing.T) {
	rules := liveNumberRules()
	s := startSBCConfig(t, func(c *config.Config) {
		routingRules(config.RoutingRule{Name: "all", Pattern: "*", To: []string{"carrier-a"}})(c)
		c.NumberRules = rules
	}, nil)
	numbers := []string{
		"15551234567", "+15551234567", "0123456", "0123456789", "01234", "55512", "1234", "9999", "1911", "1912", "191", "911", "+911",
		"8123456", "812345678", "81234", "612345", "642345", "6123456", "7123456", "70000000", "5123", "51234", "1555123", "99", "0", "41", "4123456789012345", "41234567890123456", "412345678901234567890",
	}
	r := rand.New(rand.NewPCG(7, 11)) //nolint:gosec // a test input, not a secret
	for range 14 {
		var b strings.Builder
		for range 1 + r.IntN(13) {
			fmt.Fprint(&b, r.IntN(10))
		}
		numbers = append(numbers, b.String())
	}
	for _, n := range numbers {
		for _, from := range []string{"attacker", "caller"} {
			want := wantNumber(rules, n, from == "attacker", from == "caller")
			if got := s.probe(fmt.Sprintf("num:%s:%s", n, from)); got != "user="+want {
				t.Errorf("%s dials %s: the trunk got %q, the reference says %q", from, n, got, "user="+want)
			}
		}
	}
}

// Mutation: a rule's edit that is not made is seen by the test above.
func TestTheNumberProbeSeesAMissingEdit(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		routingRules(config.RoutingRule{Name: "all", Pattern: "*", To: []string{"carrier-a"}})(c)
		c.NumberRules = liveNumberRules()
	}, func(f Files) {
		for name, content := range f {
			f[name] = strings.ReplaceAll(content, "$rU = $var(np) + $var(nn);", "$var(nothing) = 1;")
		}
	})
	if got := s.probe("num:15551234567:attacker"); got != "user=15551234567" {
		t.Errorf("with the edit taken out the trunk got %q", got)
	}
}
