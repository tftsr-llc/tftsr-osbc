// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"slices"

	"github.com/tftsr-llc/tftsr-osbc/internal/numpattern"
)

// Number rules (number_rules[]) edit the number asked for, which is the user part of the Request-URI. An inbound rule runs before the routing rules
// read the number, so what routes is the edited number; it may be limited to calls from some trunks or classification rules. An outbound rule runs
// when the destination trunk is known, just before the call is sent, and may be limited to some trunks. Within a stage the first rule whose pattern
// takes the number is the only one applied. A "+" before the number is not part of it and stays where it is.
//
// An emergency number is never edited: a rule may not be written for one, and the script leaves alone a call for one and a number that an edit would turn into
// one. A call that is only marked as an emergency is routed by its number as dialled; the rules edit it as a last try, when nothing takes that number.

const (
	NumberInbound  = "inbound"
	NumberOutbound = "outbound"
	// MaxNumberRules bounds the tests a call goes through for number rules.
	MaxNumberRules = 128
)

// NumberRule edits a number that the pattern takes: it removes digits from the left and from the right, then adds digits in front and behind.
type NumberRule struct {
	Name  string `json:"name"`
	Stage string `json:"stage"`
	// FromTrunks and FromRules limit an inbound rule to calls from those trunks, or admitted by those classification rules; with neither it takes
	// a call from anywhere.
	FromTrunks []string `json:"from_trunks,omitempty"`
	FromRules  []string `json:"from_rules,omitempty"`
	// ToTrunks limits an outbound rule to calls sent to those trunks; empty takes every trunk.
	ToTrunks []string `json:"to_trunks,omitempty"`
	// Pattern is what the whole number must match (numpattern: digits, x, [...], a * at the end); "*" takes any number.
	Pattern     string `json:"pattern"`
	RemoveLeft  int    `json:"remove_left,omitempty"`
	RemoveRight int    `json:"remove_right,omitempty"`
	AddPrefix   string `json:"add_prefix,omitempty"`
	AddSuffix   string `json:"add_suffix,omitempty"`
}

func (r NumberRule) clone() NumberRule {
	r.FromTrunks, r.FromRules, r.ToTrunks = slices.Clone(r.FromTrunks), slices.Clone(r.FromRules), slices.Clone(r.ToTrunks)
	return r
}

// Edit is what the rule does to a number it takes.
func (r NumberRule) Edit() numpattern.Edit {
	return numpattern.Edit{RemoveLeft: r.RemoveLeft, RemoveRight: r.RemoveRight, Prefix: r.AddPrefix, Suffix: r.AddSuffix}
}

// Parsed is the rule's pattern; it is meaningful for a rule that passed validation.
func (r NumberRule) Parsed() numpattern.Pattern {
	p, _ := numpattern.Parse(r.Pattern)
	return p
}

func (c Config) validateNumberRules() error {
	if len(c.NumberRules) > MaxNumberRules {
		return bad("more than %d number rules", MaxNumberRules)
	}
	trunks := map[string]Trunk{}
	for _, t := range c.Trunks {
		trunks[t.Name] = t
	}
	classes := map[string]string{}
	for _, r := range c.Classification {
		classes[r.Name] = r.Action
	}
	emergency := c.emergencyNumbers()
	names := map[string]bool{}
	for i, r := range c.NumberRules {
		switch {
		case !nameRe.MatchString(r.Name):
			return bad("number rule name %q must match %s", r.Name, nameRe)
		case names[r.Name]:
			return bad("duplicate number rule name %q", r.Name)
		case r.Stage != NumberInbound && r.Stage != NumberOutbound:
			return bad("number rule %q: stage must be %q or %q", r.Name, NumberInbound, NumberOutbound)
		case r.Pattern == "":
			return bad("number rule %q needs a pattern (* takes any number)", r.Name)
		case r.Stage == NumberOutbound && len(r.FromTrunks)+len(r.FromRules) > 0:
			return bad("number rule %q: from_trunks and from_rules limit an inbound rule; an outbound rule has to_trunks", r.Name)
		case r.Stage == NumberInbound && len(r.ToTrunks) > 0:
			return bad("number rule %q: to_trunks limits an outbound rule; an inbound rule has from_trunks and from_rules", r.Name)
		case len(r.FromTrunks) > MaxRoutingSources || len(r.FromRules) > MaxRoutingSources || len(r.ToTrunks) > MaxRoutingSources:
			return bad("number rule %q names more than %d trunks or rules", r.Name, MaxRoutingSources)
		}
		names[r.Name] = true
		p, err := numpattern.Parse(r.Pattern)
		if err != nil {
			return bad("number rule %q: pattern: %v", r.Name, err)
		}
		if err := r.Edit().Validate(); err != nil {
			return bad("number rule %q: %v", r.Name, err)
		}
		if cut := r.RemoveLeft + r.RemoveRight; cut > 0 && cut >= p.MinLen() {
			return bad("number rule %q removes %d digits, and the shortest number its pattern takes has %d: at least one digit has to stay", r.Name, r.RemoveLeft+r.RemoveRight, p.MinLen())
		}
		if slices.ContainsFunc(emergency, p.Names) {
			return bad("number rule %q is written for an emergency number: the number of an emergency call is never edited", r.Name)
		}
		// the script never makes such a number, so a call for one would go on as the number it was: refuse a rule that could be taken for a way to reach it
		if i := slices.IndexFunc(emergency, func(e string) bool { return p.CanYield(r.Edit(), e) }); i >= 0 {
			return bad("number rule %q could turn a number into the emergency number %s, which the SBC never does (the call would go on as dialled): narrow its pattern so that no number gives it", r.Name, emergency[i])
		}
		if err := c.validateRuleSources(r, trunks, classes); err != nil {
			return err
		}
		for _, e := range c.NumberRules[:i] {
			if e.Stage == r.Stage && len(e.FromTrunks)+len(e.FromRules)+len(e.ToTrunks) == 0 && e.Parsed().Covers(p) {
				return bad("number rule %q is never reached: the rule %q before it takes every number it could", r.Name, e.Name)
			}
		}
	}
	return nil
}

// validateRuleSources checks the trunks and classification rules a number rule names.
func (c Config) validateRuleSources(r NumberRule, trunks map[string]Trunk, classes map[string]string) error {
	for k, n := range r.ToTrunks {
		if _, ok := trunks[n]; !ok {
			return bad("number rule %q refers to unknown trunk %s", r.Name, show(n))
		}
		if slices.Contains(r.ToTrunks[:k], n) {
			return bad("number rule %q names trunk %q twice", r.Name, n)
		}
	}
	for k, n := range r.FromTrunks {
		t, ok := trunks[n]
		if !ok {
			return bad("number rule %q refers to unknown trunk %s", r.Name, show(n))
		}
		if slices.Contains(r.FromTrunks[:k], n) {
			return bad("number rule %q names trunk %q twice", r.Name, n)
		}
		if err := c.selectableBySource(t); err != nil {
			return bad("number rule %q: %v", r.Name, err)
		}
	}
	for k, n := range r.FromRules {
		action, ok := classes[n]
		switch {
		case !ok:
			return bad("number rule %q refers to unknown classification rule %s", r.Name, show(n))
		case action == ClassReject:
			return bad("number rule %q: classification rule %q rejects its calls, so none comes from it", r.Name, n)
		case slices.Contains(r.FromRules[:k], n):
			return bad("number rule %q names classification rule %q twice", r.Name, n)
		}
	}
	return nil
}
