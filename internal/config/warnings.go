// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
)

// Levels of a Warning. A warning asks for a change; a note is a fact that is as it should be at many sites, told once where a change is reviewed.
const (
	LevelWarning = "warning"
	LevelNote    = "note"
)

// Codes of the warnings, for a program that reads them; a code keeps its meaning.
const (
	// WarnEmergencyNoRoute: no route and no rule is written for an emergency number, so the trunks are tried in the order they are written.
	WarnEmergencyNoRoute = "emergency_no_route"
	// WarnEmergencyBack: an emergency call that comes in from a trunk is offered to that same trunk first.
	WarnEmergencyBack = "emergency_back_to_source"
	// WarnEmergencyNoFallback: an emergency call that fails on its first trunk does not move on to some other trunk.
	WarnEmergencyNoFallback = "emergency_no_fallback"
)

// Warning is something that is legal in the configuration but worth a person's eye. Everyone who may see the state of the SBC sees it, so it is made of the names
// of trunks and rules and of emergency numbers only: never an address, a path, a URL or the text of a file.
type Warning struct {
	Code  string `json:"code"`
	Level string `json:"level"`
	// Text says what happens, Do what to change.
	Text string `json:"text"`
	Do   string `json:"do"`
}

func (w Warning) String() string { return w.Text + " " + w.Do }

// emergencyFault is one fault of the way an emergency number is carried; numbers with the same fault are told as one warning.
type emergencyFault struct {
	code, trunk string
	to          string // the trunk the calls of trunk should be sent to; empty when the configuration does not show which
	by          string // the rule that sends the call back; empty when no rule takes it
	misses      string // the rule that looks as if it took the call and does not
	parallel    bool   // it does not because it rings its trunks at once
	located     bool   // the calls of trunk itself are routed by location: they do not come back
	unsure      bool   // nothing shows that the site takes emergency calls from trunk: a note
	noSource    bool   // trunk has no address in the configuration, so a rule cannot name it as a source yet
}

// Warnings are what is legal in the configuration but worth a person's eye; they never stop it from being used. A configuration with fewer than two trunks
// has none: there is no choice to make for an emergency call.
func (c Config) Warnings() []Warning {
	if len(c.Trunks) < 2 {
		return nil
	}
	var faults []emergencyFault
	numbers := map[emergencyFault][]string{}
	for _, n := range c.emergencyNumbers() {
		for _, f := range c.emergencyFaults(n) {
			if _, ok := numbers[f]; !ok {
				faults = append(faults, f)
			}
			numbers[f] = append(numbers[f], n)
		}
	}
	var out []Warning
	for _, f := range faults {
		out = append(out, f.warning(numbers[f]))
	}
	return append(out, c.fallbackNotes()...)
}

// emergencyFaults are the faults of the way a call to n is carried.
func (c Config) emergencyFaults(n string) []emergencyFault {
	first := c.chain(nil, n)[0] // where a call goes that no rule takes
	takes := c.takers(n)
	explicit := slices.ContainsFunc(c.Routes, func(r Route) bool { return strings.HasPrefix(n, r.Prefix) }) ||
		slices.Contains(takes, true)
	if !explicit {
		if c.allLocated(n) {
			return nil
		}
		i := slices.IndexFunc(c.Trunks, func(t Trunk) bool { return t.Name == first })
		f := c.faultOf(WarnEmergencyNoRoute, c.Trunks[i], n, takes)
		f.located = c.located(c.Trunks[i], n)
		return []emergencyFault{f}
	}
	var out []emergencyFault
	for _, t := range c.Trunks {
		if c.located(t, n) {
			continue
		}
		i := c.ruleWhere(func(i int, r RoutingRule) bool { return takes[i] && (anySource(r) || c.namesSource(r, t)) })
		switch {
		case i >= 0 && c.namesSource(c.Routing[i], t):
			// the rule was written for the calls of this trunk
			if c.Routing[i].To[0] == t.Name {
				f := c.faultOf(WarnEmergencyBack, t, n, takes)
				f.by = c.Routing[i].Name
				out = append(out, f)
			}
		case i >= 0 && c.Routing[i].To[0] != t.Name, i < 0 && first != t.Name:
		default:
			// Nothing was written for the calls of this trunk, while its other calls go elsewhere. A business whose route for 911 is its carrier has
			// the same shape, and its carrier never sends it such a call: only the emergency section marks a site that takes them.
			if c.usualRule(t, n, takes) >= 0 {
				f := c.faultOf(WarnEmergencyBack, t, n, takes)
				f.unsure = c.Emergency == nil
				if i >= 0 {
					f.by = c.Routing[i].Name
				}
				out = append(out, f)
			}
		}
	}
	return out
}

// faultOf fills in what the configuration shows about the other calls of trunk t.
func (c Config) faultOf(code string, t Trunk, n string, takes []bool) emergencyFault {
	f := emergencyFault{code: code, trunk: t.Name, noSource: len(t.StaticAddresses()) == 0}
	if i := c.usualRule(t, n, takes); i >= 0 {
		r := c.Routing[i]
		f.to = r.To[0]
		if r.Numbers().Match(n) {
			f.misses, f.parallel = r.Name, r.Parallel()
		}
	} else if len(c.Trunks) == 2 {
		f.to = c.Trunks[0].Name
		if f.to == t.Name {
			f.to = c.Trunks[1].Name
		}
	}
	return f
}

// usualRule is the index of the rule that says where the calls of t go when they are not emergency calls: one that would match n if there is one. -1: none.
func (c Config) usualRule(t Trunk, n string, takes []bool) int {
	elsewhere := func(i int, r RoutingRule) bool { return !takes[i] && c.namesSource(r, t) && r.To[0] != t.Name }
	if i := c.ruleWhere(func(i int, r RoutingRule) bool { return elsewhere(i, r) && r.Numbers().Match(n) }); i >= 0 {
		return i
	}
	return c.ruleWhere(elsewhere)
}

// ruleWhere is the index of the first routing rule that ok accepts, -1 when none does.
func (c Config) ruleWhere(ok func(i int, r RoutingRule) bool) int {
	for i, r := range c.Routing {
		if ok(i, r) {
			return i
		}
	}
	return -1
}

// takers says for each routing rule whether it takes a call to the emergency number n, as the renderer decides it.
func (c Config) takers(n string) []bool {
	numbers, out := c.emergencyNumbers(), make([]bool, len(c.Routing))
	for i, r := range c.Routing {
		out[i] = len(r.To) > 0 && !r.Parallel() && r.NamesEmergency(numbers) && r.Numbers().Match(n)
	}
	return out
}

func anySource(r RoutingRule) bool { return len(r.FromTrunks)+len(r.FromRules) == 0 }

// namesSource says whether r is written for the calls of trunk t: it names the trunk, or a classification rule whose sources hold an address of it.
func (c Config) namesSource(r RoutingRule, t Trunk) bool {
	if len(r.To) == 0 {
		return false
	}
	if slices.Contains(r.FromTrunks, t.Name) {
		return true
	}
	return slices.ContainsFunc(c.Classification, func(cr ClassificationRule) bool {
		return cr.Action == ClassAllow && slices.Contains(r.FromRules, cr.Name) && slices.ContainsFunc(t.StaticAddresses(), cr.holds)
	})
}

// holds says whether the address is one of the rule's sources.
func (r ClassificationRule) holds(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && slices.ContainsFunc(r.compiled().Networks, func(s string) bool {
		_, n, err := net.ParseCIDR(s)
		return err == nil && n.Contains(ip)
	})
}

// located says whether a call to n from trunk t is routed by location (docs/LOST.md), which asks neither the rules nor the routes.
func (c Config) located(t Trunk, n string) bool {
	return c.LoST != nil && c.Emergency != nil && slices.Contains(c.Emergency.Numbers, n) && len(t.StaticAddresses()) > 0
}

// allLocated says whether that holds for everyone who may send a call: also the allowed sources and those a classification rule admits.
func (c Config) allLocated(n string) bool {
	var known []string
	for _, t := range c.Trunks {
		if !c.located(t, n) {
			return false
		}
		known = append(known, t.StaticAddresses()...)
	}
	if len(c.Security.AllowedSources) > 0 && (c.Emergency.Mode() != EmergencyFromTrunksAndAllowed || len(c.Security.Hosts()) > 0) {
		return false
	}
	for _, r := range c.Classification {
		if r.Action != ClassAllow {
			continue
		}
		for _, s := range r.Sources {
			if !slices.Contains(known, CanonicalHost(s)) {
				return false
			}
		}
	}
	return true
}

// warning puts the fault in words, for the numbers that have it.
func (f emergencyFault) warning(numbers []string) Warning {
	all := strings.Join(numbers, ", ")
	level := LevelWarning
	var text, do strings.Builder
	if f.code == WarnEmergencyNoRoute {
		fmt.Fprintf(&text, "No route and no routing rule is written for %s. The 911 safety net offers such a call to the trunks in the order they are written, first to %q.", all, f.trunk)
		if !f.located {
			fmt.Fprintf(&text, " A call that came in from %q is offered back to it first.", f.trunk)
		}
		fmt.Fprintf(&do, "Add a route to the trunk that should take these calls (prefix %s).", quoted(numbers))
		if !f.located {
			fmt.Fprintf(&do, " If %q itself sends you such calls (an ESInet or a selective router does), add a routing rule for them: %s", f.trunk, f.rule(numbers))
		}
	} else {
		fmt.Fprintf(&text, "A call to %s that comes in from trunk %q is offered back to %q first", all, f.trunk, f.trunk)
		if f.by != "" {
			fmt.Fprintf(&text, ": routing rule %q sends it there.", f.by)
		} else {
			text.WriteString(": no routing rule for such a call from this trunk is written.")
		}
		if f.unsure {
			level = LevelNote
			fmt.Fprintf(&do, "Nothing, if %q never sends you such calls (a carrier does not, an ESInet or a selective router does). Otherwise: ", f.trunk)
		}
		if f.by != "" {
			fmt.Fprintf(&do, "Change rule %q, or add a routing rule before it: %s", f.by, f.rule(numbers))
		} else {
			fmt.Fprintf(&do, "Add a routing rule: %s", f.rule(numbers))
		}
	}
	if f.misses != "" {
		why := "its prefix or pattern is not written for the number, digit for digit"
		if f.parallel {
			why = "it rings its trunks at once"
		}
		fmt.Fprintf(&text, " Rule %q does not take emergency calls, because %s.", f.misses, why)
	}
	return Warning{Code: f.code, Level: level, Text: text.String(), Do: do.String()}
}

// rule is the routing rule to add, as the fields of the configuration.
func (f emergencyFault) rule(numbers []string) string {
	to := "to: the trunk that should answer them"
	if f.to != "" {
		to = fmt.Sprintf("to [%q]", f.to)
	}
	out := fmt.Sprintf("prefix %s, from_trunks [%q], %s.", quoted(numbers), f.trunk, to)
	if len(numbers) > 1 {
		out += " A rule or route holds one prefix, so write one for each number."
	}
	if f.noSource {
		out += fmt.Sprintf(" List the addresses of %q under its sources first: a rule cannot name it without.", f.trunk)
	}
	return out
}

func quoted(names []string) string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, strconv.Quote(n))
	}
	return strings.Join(out, ", ")
}

// maxNamed is how many trunks a note names.
const maxNamed = 5

// fallbackNotes tell, once for each number (numbers that share it together), which trunks an emergency call does not move on to when its first one fails.
func (c Config) fallbackNotes() []Warning {
	type gap struct {
		head, out     string
		media, length bool // why: the media of some differs, the chain is full before some
	}
	var gaps []gap
	numbers := map[gap][]string{}
	for _, n := range c.emergencyNumbers() {
		if c.allLocated(n) {
			continue // the LoST answer and lost.default_trunk say where it goes
		}
		in := c.chain(nil, n)
		head := slices.IndexFunc(c.Trunks, func(t Trunk) bool { return t.Name == in[0] })
		var left []string
		g := gap{head: in[0]}
		for _, t := range c.Trunks {
			if slices.Contains(in, t.Name) {
				continue
			}
			why := fmt.Sprintf("a call is tried on at most %d trunks", MaxEmergencyChain)
			if ok, differs := c.canFollow(c.Trunks[head], t); !ok {
				why, g.media = "it differs in "+differs, true
			} else {
				g.length = true
			}
			left = append(left, fmt.Sprintf("%q (%s)", t.Name, why))
		}
		if len(left) == 0 {
			continue
		}
		if n := len(left) - maxNamed; n > 0 {
			left = append(left[:maxNamed], fmt.Sprintf("and %d more", n))
		}
		g.out = strings.Join(left, ", ")
		if _, ok := numbers[g]; !ok {
			gaps = append(gaps, g)
		}
		numbers[g] = append(numbers[g], n)
	}
	var out []Warning
	for _, g := range gaps {
		do := "Nothing, if it should not go there."
		if g.media {
			do += fmt.Sprintf(" Otherwise give such a trunk the same codecs, media security, media address and address family as %q: a call that moves on keeps its media.", g.head)
		}
		if g.length {
			do += " A trunk that a route or a rule written for the number names comes before the others."
		}
		out = append(out, Warning{Code: WarnEmergencyNoFallback, Level: LevelNote,
			Text: fmt.Sprintf("A call to %s that trunk %q does not take does not move on to %s.", strings.Join(numbers[g], ", "), g.head, g.out),
			Do:   do})
	}
	return out
}
