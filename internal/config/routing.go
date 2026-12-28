// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"slices"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/numpattern"
)

// The routing rules (routing[]) are read top down and the first whose conditions all hold picks the trunk. A number no rule takes is left to
// routes[], where the longest prefix wins. A rule matches where the call comes from, as the SBC's own trust check knows it, and the number asked for.

// An emergency call is left to routes[] unless a rule names its number: a rule whose prefix does not start with an emergency number never takes a
// call for one. A call marked as an emergency that asks for an ordinary number is left to routes[] too, and follows the rules only when that has nothing.

// Bounds: each rule is a test on every call.
const (
	MaxRoutingRules   = 256
	MaxRoutingSources = 32
	maxRoutingPrefix  = 32
	// MaxRoutingDestinations is how many trunks a rule may try for one call.
	MaxRoutingDestinations = 4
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
	// Pattern matches the whole number instead (numpattern: digits, x, [...], a * at the end). Not with a prefix.
	Pattern string `json:"pattern,omitempty"`
	// To is the trunk the call goes to, and after it, in order, the ones it moves on to when that one cannot take it.
	To []string `json:"to"`
	// FailoverOn is the replies that move the call on to the next destination; none means the default of FailoverReplies.
	FailoverOn []int `json:"failover_on,omitempty"`
	// Mode is "serial" (the default: the destinations are tried one after the other) or "parallel" (they all ring at once and the first to
	// answer takes the call). A parallel rule never takes an emergency call.
	Mode string `json:"mode,omitempty"`
	// Record has the calls this rule routes recorded at the recording servers (the siprec section), from the moment they are answered. An administrator may
	// still end a recording through the API.
	Record bool `json:"record,omitempty"`
	// marked is for the renderer only (WithEmergencyNet): the rule takes a call marked as an emergency to an ordinary number, after routes[] had nothing for it.
	marked bool
}

// The modes of a rule.
const (
	RoutingSerial   = "serial"
	RoutingParallel = "parallel"
)

// Marked says whether the rule is one WithEmergencyNet adds for calls marked as emergencies that ask for an ordinary number.
func (r RoutingRule) Marked() bool { return r.marked }

// MarkedCopyOf says whether the rule is the one WithEmergencyNet adds for the rule of that name.
func (r RoutingRule) MarkedCopyOf(name string) bool { return r.marked && r.Name == markedPrefix+name }

// Parallel says whether the rule rings all its destinations at once.
func (r RoutingRule) Parallel() bool { return r.Mode == RoutingParallel }

// FailoverReplies is the replies that move a call of the rule on, in order; nil with one destination.
func (r RoutingRule) FailoverReplies() []int {
	if len(r.To) < 2 || r.Parallel() {
		return nil
	}
	if len(r.FailoverOn) == 0 {
		return []int{408, 503}
	}
	out := slices.Clone(r.FailoverOn)
	slices.Sort(out)
	return out
}

// answersNotFailures are the replies that say nothing against the destination: it asks the caller to authenticate, the person called is busy, or the
// caller gave up. A call is not moved on for them, and a 6xx is an answer for the whole network.
var answersNotFailures = []int{401, 407, 486, 487}

// validateDestinations checks the list of trunks a rule tries and what moves a call along it.
func (c Config) validateDestinations(r RoutingRule, trunks map[string]Trunk) error {
	if len(r.To) < 1 || len(r.To) > MaxRoutingDestinations {
		return bad("routing rule %q: to must name 1 to %d destinations", r.Name, MaxRoutingDestinations)
	}
	for i, n := range r.To {
		t, ok := trunks[n]
		if !ok {
			return bad("routing rule %q refers to unknown trunk %s", r.Name, show(n))
		}
		if slices.Contains(r.To[:i], n) {
			return bad("routing rule %q names destination %q twice", r.Name, n)
		}
		// a call that is moved on keeps its media session, so the next destination has to be offered the same media
		first := trunks[r.To[0]]
		if !sameCodecs(t.AllowedCodecs, first.AllowedCodecs) {
			return bad("routing rule %q: trunks %q and %q differ in allowed_codecs, so a call cannot move between them", r.Name, first.Name, n)
		}
		if t.MediaSecurity != first.MediaSecurity || t.MediaOf(c) != first.MediaOf(c) || isV6(t.Local(c.Listen)) != isV6(first.Local(c.Listen)) {
			return bad("routing rule %q: trunks %q and %q differ in media security, media address or address family, so a call cannot move between them", r.Name, first.Name, n)
		}
	}
	if len(r.FailoverOn) > 0 && len(r.To) < 2 {
		return bad("routing rule %q: failover_on needs several destinations", r.Name)
	}
	if err := c.validateMode(r, trunks); err != nil {
		return err
	}
	for i, code := range r.FailoverOn {
		if code < 400 || code > 599 || slices.Contains(answersNotFailures, code) {
			return bad("routing rule %q: failover_on %d is not a failure of a destination (400 to 599, without %v)", r.Name, code, answersNotFailures)
		}
		if slices.Contains(r.FailoverOn[:i], code) {
			return bad("routing rule %q names failover_on %d twice", r.Name, code)
		}
	}
	return nil
}

// validateMode checks a rule's mode. A fork keeps one media session, one send socket and one set of per-call settings read from the trunk, so the
// trunks of a fork must be alike in everything those settings come from.
func (c Config) validateMode(r RoutingRule, trunks map[string]Trunk) error {
	switch r.Mode {
	case "", RoutingSerial:
		return nil
	case RoutingParallel:
	default:
		return bad("routing rule %q: mode %s is not %q or %q", r.Name, show(r.Mode), RoutingSerial, RoutingParallel)
	}
	if len(r.To) < 2 {
		return bad("routing rule %q: a parallel rule needs 2 to %d destinations", r.Name, MaxRoutingDestinations)
	}
	if len(r.FailoverOn) > 0 {
		return bad("routing rule %q: failover_on does not apply to a parallel rule (every destination is tried at once)", r.Name)
	}
	if r.NamesEmergency(c.emergencyNumbers()) {
		return bad("routing rule %q: a parallel rule cannot name an emergency number: emergency calls are routed in order", r.Name)
	}
	first := trunks[r.To[0]]
	for _, n := range r.To {
		t := trunks[n]
		switch {
		case len(t.Alternates) > 0:
			return bad("routing rule %q: trunk %q has alternates, which a parallel rule cannot use", r.Name, n)
		case t.MSRP:
			return bad("routing rule %q: trunk %q carries msrp, which a parallel rule cannot use", r.Name, n)
		case t.Record:
			return bad("routing rule %q: trunk %q records, which a parallel rule cannot use (set record on the rule: the trunk that answers is not known when the call is marked)", r.Name, n)
		case t.Transport != first.Transport:
			return bad("routing rule %q: trunks %q and %q differ in transport", r.Name, first.Name, n)
		case t.Local(c.Listen) != first.Local(c.Listen) || t.LocalAddress != first.LocalAddress:
			return bad("routing rule %q: trunks %q and %q differ in local address", r.Name, first.Name, n)
		case t.TLSContext != first.TLSContext || t.TLSServerName != first.TLSServerName:
			return bad("routing rule %q: trunks %q and %q differ in their TLS settings", r.Name, first.Name, n)
		case t.MaxReplayBody != first.MaxReplayBody:
			return bad("routing rule %q: trunks %q and %q differ in max_replay_body", r.Name, first.Name, n)
		case t.Redirects != first.Redirects:
			return bad("routing rule %q: trunks %q and %q differ in redirects", r.Name, first.Name, n)
		case MediaSourceFlags(t.MediaSource) != MediaSourceFlags(first.MediaSource):
			return bad("routing rule %q: trunks %q and %q differ in media_source", r.Name, first.Name, n)
		case t.ReferPolicy() != first.ReferPolicy() || t.PSAP != first.PSAP || t.ReferTo != first.ReferTo:
			return bad("routing rule %q: trunks %q and %q differ in refer", r.Name, first.Name, n)
		}
	}
	return nil
}

func (r RoutingRule) clone() RoutingRule {
	r.FromTrunks, r.FromRules, r.To = slices.Clone(r.FromTrunks), slices.Clone(r.FromRules), slices.Clone(r.To)
	r.FailoverOn = slices.Clone(r.FailoverOn)
	return r
}

// Numbers is the numbers the rule takes: its pattern, else those that start with its prefix.
func (r RoutingRule) Numbers() numpattern.Pattern {
	written := r.Pattern
	if written == "" {
		written = r.Prefix + "*"
	}
	p, _ := numpattern.Parse(written) // validated: a rule in force always parses
	return p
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

// NamesEmergency says whether the rule is written for one of the emergency numbers, digit for digit, so that it takes emergency calls.
func (r RoutingRule) NamesEmergency(numbers []string) bool {
	return slices.ContainsFunc(numbers, r.Numbers().Names)
}

// unreachable says whether the rules before r already take every call r could.
func unreachable(earlier []RoutingRule, r RoutingRule, emergency []string) bool {
	trunks, rules := map[string]bool{}, map[string]bool{}
	for _, e := range earlier {
		// an earlier rule that leaves emergency calls alone does not keep them from a later one that names them
		if !e.Numbers().Covers(r.Numbers()) || (r.NamesEmergency(emergency) && !e.NamesEmergency(emergency)) {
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
		case strings.HasPrefix(r.Name, netPrefix):
			return bad("routing rule name %q: the prefix %q is the 911 safety net's own", r.Name, netPrefix)
		case r.Prefix != "" && (len(r.Prefix) > maxRoutingPrefix || !allDigits(r.Prefix)):
			return bad("routing rule %q: prefix must be 1 to %d digits", r.Name, maxRoutingPrefix)
		case r.Prefix != "" && r.Pattern != "":
			return bad("routing rule %q takes a prefix or a pattern, not both", r.Name)
		case r.Prefix == "" && r.Pattern == "" && len(r.FromTrunks)+len(r.FromRules) == 0:
			return bad("routing rule %q needs a prefix, a pattern, from_trunks or from_rules", r.Name)
		case len(r.FromTrunks) > MaxRoutingSources || len(r.FromRules) > MaxRoutingSources:
			return bad("routing rule %q names more than %d sources", r.Name, MaxRoutingSources)
		}
		names[r.Name] = true
		if r.Pattern != "" {
			if _, err := numpattern.Parse(r.Pattern); err != nil {
				return bad("routing rule %q: pattern: %v", r.Name, err)
			}
		}
		if err := c.validateDestinations(r, trunks); err != nil {
			return err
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
