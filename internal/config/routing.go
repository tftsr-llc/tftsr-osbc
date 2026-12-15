// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"slices"
	"strings"
)

// The routing rules (routing[]) are read top down and the first whose conditions all hold picks the trunk. A number no rule takes is left to
// routes[], where the longest prefix wins. A rule matches where the call comes from, as the SBC's own trust check knows it, and the number asked for.

// An emergency call is left to routes[] unless a rule names its number: a rule whose prefix does not start with an emergency number never takes a
// call for one, or a call marked as an emergency.

// Bounds: each rule is a test on every call.
const (
	MaxRoutingRules   = 256
	MaxRoutingSources = 32
	maxRoutingPrefix  = 32
)

// RoutingRule sends calls to a destination. The same type is a compiled route in the model, with a prefix and one destination only.
type RoutingRule struct {
	Name string `json:"name"`
	// FromTrunks and FromRules limit the rule to calls from one of these trunks, or admitted by one of these classification rules. With neither,
	// the rule takes a call from anywhere.
	FromTrunks []string `json:"from_trunks,omitempty"`
	FromRules  []string `json:"from_rules,omitempty"`
	// Prefix is the leading digits of the number asked for (one "+" before it is not counted); empty takes any Request-URI.
	Prefix string `json:"prefix"`
	// To is the trunk the call goes to. A list, for the failover that is to come; one entry now.
	To []string `json:"to"`
}

func (r RoutingRule) clone() RoutingRule {
	r.FromTrunks, r.FromRules, r.To = slices.Clone(r.FromTrunks), slices.Clone(r.FromRules), slices.Clone(r.To)
	return r
}

// emergencyNumbers are the numbers that stay with routes[] unless a rule names them: 911 whatever is configured, and the configured ones.
func (c Config) emergencyNumbers() []string {
	out := []string{"911"}
	if c.Emergency != nil {
		out = append(out, c.Emergency.Numbers...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// NamesEmergency says whether the prefix of a rule starts with one of the emergency numbers, so that the rule takes emergency calls.
func (r RoutingRule) NamesEmergency(numbers []string) bool {
	return slices.ContainsFunc(numbers, func(n string) bool { return strings.HasPrefix(r.Prefix, n) })
}

// unreachable says whether the rules before r already take every call r could.
func unreachable(earlier []RoutingRule, r RoutingRule, emergency []string) bool {
	trunks, rules := map[string]bool{}, map[string]bool{}
	for _, e := range earlier {
		// an earlier rule that leaves emergency calls alone does not keep them from a later one that names them
		if !strings.HasPrefix(r.Prefix, e.Prefix) || (r.NamesEmergency(emergency) && !e.NamesEmergency(emergency)) {
			continue
		}
		if len(e.FromTrunks)+len(e.FromRules) == 0 {
			return true // it takes calls from anywhere
		}
		for _, t := range e.FromTrunks {
			trunks[t] = true
		}
		for _, n := range e.FromRules {
			rules[n] = true
		}
	}
	if len(r.FromTrunks)+len(r.FromRules) == 0 {
		return false
	}
	return !slices.ContainsFunc(r.FromTrunks, func(t string) bool { return !trunks[t] }) &&
		!slices.ContainsFunc(r.FromRules, func(n string) bool { return !rules[n] })
}

// selectableBySource says why a routing rule cannot name the trunk as where a call comes from: a call's source is known by its address alone.
func (c Config) selectableBySource(t Trunk) error {
	addresses := t.StaticAddresses()
	if len(addresses) == 0 {
		return bad("trunk %q cannot be told apart by the source of a call: it has a host name and no sources", t.Name)
	}
	multi := len(c.Listen.All()) > 1
	for _, o := range c.Trunks {
		if o.Name == t.Name || (multi && o.Local(c.Listen) != t.Local(c.Listen)) {
			continue
		}
		if slices.ContainsFunc(o.StaticAddresses(), func(a string) bool { return slices.Contains(addresses, a) }) {
			return bad("trunk %q cannot be told apart by the source of a call: trunk %q sends from the same address", t.Name, o.Name)
		}
	}
	return nil
}

func (c Config) validateRouting() error {
	if len(c.Routing) > MaxRoutingRules {
		return bad("more than %d routing rules", MaxRoutingRules)
	}
	trunks := map[string]Trunk{}
	for _, t := range c.Trunks {
		trunks[t.Name] = t
	}
	classes := map[string]string{} // classification rule name to action
	for _, r := range c.Classification {
		classes[r.Name] = r.Action
	}
	names := map[string]bool{}
	for i, r := range c.Routing {
		switch {
		case !nameRe.MatchString(r.Name):
			return bad("routing rule name %q must match %s", r.Name, nameRe)
		case names[r.Name]:
			return bad("duplicate routing rule name %q", r.Name)
		case r.Prefix != "" && (len(r.Prefix) > maxRoutingPrefix || !allDigits(r.Prefix)):
			return bad("routing rule %q: prefix must be 1 to %d digits", r.Name, maxRoutingPrefix)
		case r.Prefix == "" && len(r.FromTrunks)+len(r.FromRules) == 0:
			return bad("routing rule %q needs a prefix, from_trunks or from_rules", r.Name)
		case len(r.FromTrunks) > MaxRoutingSources || len(r.FromRules) > MaxRoutingSources:
			return bad("routing rule %q names more than %d sources", r.Name, MaxRoutingSources)
		case len(r.To) != 1:
			return bad("routing rule %q: to must name one destination", r.Name)
		}
		names[r.Name] = true
		if _, ok := trunks[r.To[0]]; !ok {
			return bad("routing rule %q refers to unknown trunk %s", r.Name, show(r.To[0]))
		}
		for k, n := range r.FromTrunks {
			t, ok := trunks[n]
			if !ok {
				return bad("routing rule %q refers to unknown trunk %s", r.Name, show(n))
			}
			if slices.Contains(r.FromTrunks[:k], n) {
				return bad("routing rule %q names trunk %q twice", r.Name, n)
			}
			if err := c.selectableBySource(t); err != nil {
				return bad("routing rule %q: %v", r.Name, err)
			}
		}
		for k, n := range r.FromRules {
			action, ok := classes[n]
			switch {
			case !ok:
				return bad("routing rule %q refers to unknown classification rule %s", r.Name, show(n))
			case action == ClassReject:
				return bad("routing rule %q: classification rule %q rejects its calls, so none comes from it", r.Name, n)
			case slices.Contains(r.FromRules[:k], n):
				return bad("routing rule %q names classification rule %q twice", r.Name, n)
			}
		}
		if unreachable(c.Routing[:i], r, c.emergencyNumbers()) {
			return bad("routing rule %q is never reached: the rules before it take every call it could", r.Name)
		}
	}
	return nil
}
