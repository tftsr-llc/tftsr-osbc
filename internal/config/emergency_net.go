// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"fmt"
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
	var out []string
	add := func(name string) {
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	routes := slices.Clone(c.Routes)
	slices.SortStableFunc(routes, func(a, b Route) int { return len(b.Prefix) - len(a.Prefix) })
	for _, r := range routes {
		if strings.HasPrefix(n, r.Prefix) {
			add(r.Trunk)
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

// chain is the destinations of a call to n that starts with first: first, then the trunks of netOrder that are not in it and can share its media, at most
// MaxEmergencyChain.
func (c Config) chain(first []string, n string) []string {
	out := slices.Clone(first)
	head := -1
	if len(out) > 0 {
		head = slices.IndexFunc(c.Trunks, func(t Trunk) bool { return t.Name == out[0] })
	}
	for _, name := range c.netOrder(n) {
		if len(out) >= MaxEmergencyChain {
			break
		}
		if slices.Contains(out, name) {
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

// WithEmergencyNet is the configuration with the rules that make a call to an emergency number always routed, for the renderer (Validate does not see
// them, and they are not written back). For each emergency number: a rule that names it keeps its own limits (from_trunks, from_rules) and gets an exact
// copy before it whose list goes on, after its own destinations, over the other trunks; and a last rule, with no limit, sends the number to every trunk, those
// named for it first. A rule for other numbers is not touched. Applied twice it adds nothing the second time. The receiver is not changed.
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
	for _, n := range numbers {
		rules = append(rules, RoutingRule{Name: netPrefix + n, Pattern: n, To: c.chain(nil, n), FailoverOn: slices.Clone(EmergencyFailoverReplies)})
	}
	c.Routing = rules
	return c
}

// validateEmergencyNet refuses a configuration that admits calls (an allowed source, or a classification rule) and has no trunk to send a call to an
// emergency number to. A configuration with no trunk and nobody admitted takes no call at all (the empty document of a node not yet set up) and passes.
func (c Config) validateEmergencyNet() error {
	if len(c.Trunks) == 0 && (len(c.Security.AllowedSources) > 0 || len(c.Classification) > 0) {
		return bad("no trunk: a call to %s (and to every number in emergency.numbers) from an allowed source could not be sent anywhere; configure at least one trunk", strings.Join(c.emergencyNumbers(), ", "))
	}
	return nil
}

// Warnings are what is legal in the configuration but worth a person's eye; they never stop it from being used.
//
//   - an emergency number nobody routes (no route whose prefix it starts with, no routing rule written for it): the safety net carries the call, but the
//     way it is carried is not a design;
//   - a trunk that cannot be a fallback for an emergency call, or one left out of the chain because it is too long.
func (c Config) Warnings() []string {
	var out []string
	for _, n := range c.emergencyNumbers() {
		explicit := slices.ContainsFunc(c.Routes, func(r Route) bool { return strings.HasPrefix(n, r.Prefix) }) ||
			slices.ContainsFunc(c.Routing, func(r RoutingRule) bool {
				return !r.Parallel() && r.NamesEmergency([]string{n}) && r.Numbers().Match(n)
			})
		if !explicit {
			out = append(out, fmt.Sprintf("no explicit route for emergency number %s (a routes[] entry whose prefix it starts with, or a routing rule written for it): "+
				"the 911 safety net sends the call to every trunk, but write a route so that the choice is yours", n))
		}
	}
	if len(c.Trunks) == 0 {
		return out
	}
	seen := map[string]bool{}
	for _, n := range c.emergencyNumbers() {
		in := c.chain(nil, n)
		head := slices.IndexFunc(c.Trunks, func(t Trunk) bool { return t.Name == in[0] })
		for _, t := range c.Trunks {
			if slices.Contains(in, t.Name) || seen[t.Name] {
				continue
			}
			seen[t.Name] = true
			if ok, why := c.canFollow(c.Trunks[head], t); !ok {
				out = append(out, fmt.Sprintf("trunk %q is not a fallback for emergency calls to %s: it differs from %q in %s, and a call that moves on keeps its media session", t.Name, n, in[0], why))
			} else {
				out = append(out, fmt.Sprintf("trunk %q is not a fallback for emergency calls to %s: a call is tried on at most %d trunks", t.Name, n, MaxEmergencyChain))
			}
		}
	}
	return out
}
