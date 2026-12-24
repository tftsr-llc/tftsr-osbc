// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"slices"
	"strings"
)

// The 911 safety net (docs/EMERGENCY.md, "A call to 911 is always routed"). A call from a trusted source (a trunk's address or an allowed source) to an
// emergency number (911 and emergency.numbers) is routed whatever the routing rules and routes[] say: WithEmergencyNet adds the routing rules that make
// it so. It is plain proxy behaviour, not the paid emergency class.

// MaxEmergencyChain is how many trunks a call to an emergency number is tried on, the one chosen first included.
const MaxEmergencyChain = 8

// EmergencyFailoverReplies are the replies (and, besides them, a destination that does not answer) that move such a call on to the next trunk, unless the
// rule that took it says otherwise.
var EmergencyFailoverReplies = []int{408, 500, 502, 503, 504}

// netPrefix starts the name of every rule WithEmergencyNet adds. Validate refuses a rule a person names that way, so the net is never mistaken for already applied.
const netPrefix = "emergency-net-"

// EmergencyDialed are the numbers a trusted source may always dial: 911 whatever is configured, and emergency.numbers.
func (c Config) EmergencyDialed() []string { return c.emergencyNumbers() }

// canFollow says whether a call that was sent to first can move on to t: it keeps its media session, so t is offered the same media (the same checks as
// validateDestinations makes for a rule's list).
func (c Config) canFollow(first, t Trunk) (bool, string) {
	switch {
	case !sameCodecs(t.AllowedCodecs, first.AllowedCodecs):
		return false, "allowed_codecs"
	case t.MediaSecurity != first.MediaSecurity || t.MediaOf(c) != first.MediaOf(c) || isV6(t.Local(c.Listen)) != isV6(first.Local(c.Listen)):
		return false, "media security, media address or address family"
	}
	return true, ""
}

// netOrder is the trunks a call to the emergency number n is offered, best first: those routes[] names for it (the longest prefix first), those a
// routing rule written for the number names (in the order of the rules), then every other trunk in the order written.
func (c Config) netOrder(n string) []string {
	out := c.routedTo(n)
	add := func(name string) {
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	for _, r := range c.Routing {
		if !r.Parallel() && r.NamesEmergency([]string{n}) && r.Numbers().Match(n) {
			for _, t := range r.To {
				add(t)
			}
		}
	}
	for _, t := range c.Trunks {
		add(t.Name)
	}
	return out
}

// routedTo is the trunks routes[] names for the number, the longest prefix first.
func (c Config) routedTo(n string) []string {
	var out []string
	routes := slices.Clone(c.Routes)
	slices.SortStableFunc(routes, func(a, b Route) int { return len(b.Prefix) - len(a.Prefix) })
	for _, r := range routes {
		if strings.HasPrefix(n, r.Prefix) && !slices.Contains(out, r.Trunk) {
			out = append(out, r.Trunk)
		}
	}
	return out
}

// chain is the destinations of a call to n that starts with first: first, then the trunks of netOrder that are not in it and can share its media, at most
// MaxEmergencyChain.
func (c Config) chain(first []string, n string) []string { return c.chainWithout(first, n, "") }

// chainWithout is chain without the trunk except.
func (c Config) chainWithout(first []string, n, except string) []string {
	out := slices.Clone(first)
	head := -1
	if len(out) > 0 {
		head = slices.IndexFunc(c.Trunks, func(t Trunk) bool { return t.Name == out[0] })
	}
	for _, name := range c.netOrder(n) {
		if len(out) >= MaxEmergencyChain {
			break
		}
		if name == except || slices.Contains(out, name) {
			continue
		}
		i := slices.IndexFunc(c.Trunks, func(t Trunk) bool { return t.Name == name })
		if i < 0 {
			continue
		}
		if head < 0 {
			head = i // nothing first: the best trunk is the head, the rest must follow it
		} else if ok, _ := c.canFollow(c.Trunks[head], c.Trunks[i]); !ok {
			continue
		}
		out = append(out, name)
	}
	return out
}

// sourceLast is the destinations of a call to n that came in from the trunk source and that no rule takes: chain (what such a call from anywhere gets) with
// the source at its end, or nil when there is nothing to change. Every other trunk of the chain stays: trunks that can follow the same first one can follow
// each other. When none can share the source's media the chain is the source alone, and the others are tried instead; the source, which cannot follow them,
// is then not the last resort. A trunk that routes[] names for n (routed) keeps the place it is written at.
func (c Config) sourceLast(chain, routed []string, source, n string) []string {
	at := slices.Index(chain, source)
	if at < 0 || (at == len(chain)-1 && at > 0) || slices.Contains(routed, source) {
		return nil
	}
	if len(chain) == 1 {
		return c.chainWithout(nil, n, source)
	}
	return append(slices.Delete(slices.Clone(chain), at, at+1), source)
}

// WithEmergencyNet is the configuration with the rules that make a call to an emergency number always routed, for the renderer (Validate does not see
// them, and they are not written back). For each emergency number: a rule that names it keeps its own limits (from_trunks, from_rules) and gets an exact
// copy before it whose list goes on, after its own destinations, over the other trunks; and a last rule, with no limit, sends the number to every trunk, those
// named for it first. Before that one, a call from a trunk that is in its list gets a rule of its own where that trunk comes last (sourceLast), when the trunk
// can be told by its address. A rule for other numbers is not touched; with the emergency section it gets a copy (marked) for calls marked as emergencies
// that ask for a number no route has. Applied twice it adds nothing the second time. The receiver is not changed.
func (c Config) WithEmergencyNet() Config {
	if len(c.Trunks) == 0 || slices.ContainsFunc(c.Routing, func(r RoutingRule) bool { return strings.HasPrefix(r.Name, netPrefix) }) {
		return c
	}
	numbers := c.emergencyNumbers()
	var rules []RoutingRule
	for _, r := range c.Routing {
		if !r.Parallel() && r.NamesEmergency(numbers) {
			for _, n := range numbers {
				if !r.Numbers().Match(n) {
					continue
				}
				to := c.chain(r.To, n)
				if len(to) == len(r.To) {
					continue
				}
				cp := r.clone()
				cp.Name, cp.Prefix, cp.Pattern, cp.To = netPrefix+r.Name+"-"+n, "", n, to
				if len(cp.FailoverOn) == 0 {
					cp.FailoverOn = slices.Clone(EmergencyFailoverReplies)
				}
				rules = append(rules, cp)
			}
		}
		rules = append(rules, r.clone())
	}
	if c.Emergency != nil {
		rules = append(rules, c.markedRules(numbers)...)
	}
	for _, n := range numbers {
		all, routed := c.chain(nil, n), c.routedTo(n)
		for _, source := range all {
			i := slices.IndexFunc(c.Trunks, func(t Trunk) bool { return t.Name == source })
			to := c.sourceLast(all, routed, source, n)
			if len(to) == 0 || c.selectableBySource(c.Trunks[i]) != nil {
				continue
			}
			rules = append(rules, RoutingRule{Name: netPrefix + n + "-from-" + source, FromTrunks: []string{source}, Pattern: n, To: to, FailoverOn: slices.Clone(EmergencyFailoverReplies)})
		}
		rules = append(rules, RoutingRule{Name: netPrefix + n, Pattern: n, To: all, FailoverOn: slices.Clone(EmergencyFailoverReplies)})
	}
	c.Routing = rules
	return c
}

const markedPrefix = netPrefix + "marked-"

// markedRules are the rules that are not written for an emergency number, as a call that is marked as an emergency follows them. Such a call is never forked:
// a parallel rule's trunks are tried in the order written.
func (c Config) markedRules(numbers []string) []RoutingRule {
	var out []RoutingRule
	for _, r := range c.Routing {
		if r.NamesEmergency(numbers) {
			continue
		}
		cp := r.clone()
		cp.Name, cp.marked = markedPrefix+r.Name, true
		if r.Parallel() {
			cp.Mode, cp.FailoverOn = "", slices.Clone(EmergencyFailoverReplies)
		}
		out = append(out, cp)
	}
	return out
}

// validateEmergencyNet refuses a configuration that admits calls (an allowed source, or a classification rule) and has no trunk to send a call to an
// emergency number to. A configuration with no trunk and nobody admitted takes no call at all (the empty document of a node not yet set up) and passes.
func (c Config) validateEmergencyNet() error {
	if len(c.Trunks) == 0 && (len(c.Security.AllowedSources) > 0 || len(c.Classification) > 0) {
		return bad("no trunk: a call to %s (and to every number in emergency.numbers) from an allowed source could not be sent anywhere; configure at least one trunk", strings.Join(c.emergencyNumbers(), ", "))
	}
	return nil
}
