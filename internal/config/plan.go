// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"net"
	"slices"
	"strings"
)

// The call-processing model: what a configuration means, whatever it is written as. A call is classified into a group by where it comes from, a call
// that no rule takes is refused, and the number it asks for picks a routing rule. Today's trunks, routes and allowed_sources compile into it
// (docs/AUDIOCODES-GAP-ANALYSIS.md, section 7); the renderer works from the model, so that what is written explicitly later (classification and
// ordered routing) goes through the same path.

// AllowedGroup is the implicit group of security.allowed_sources. It is not a name a trunk can have.
const AllowedGroup = "~allowed"

// Plan is a compiled configuration.
type Plan struct {
	Groups []Group `json:"groups"`
	// Classification is read top down. A call that no rule takes is refused.
	Classification []ClassRule `json:"classification"`
	// Rules are read top down before Routing: the first whose conditions all hold picks the destination.
	Rules []RoutingRule `json:"rules,omitempty"`
	// Numbers are the number rules, in the order written, both stages.
	Numbers []NumberRule `json:"numbers,omitempty"`
	// EmergencyNumbers are the numbers a rule takes only when its prefix names one of them.
	EmergencyNumbers []string `json:"emergency_numbers,omitempty"`
	// Routing is ordered by prefix; of the rules whose prefix a number starts with, the longest wins.
	Routing []RoutingRule `json:"routing"`
}

// Group is who a call comes from.
type Group struct {
	Name string `json:"name"`
	// Trunk is the trunk (the set of peer addresses) of the group. The group of the allowed list has none.
	Trunk string `json:"trunk,omitempty"`
}

// ClassRule puts a call into a group by its source, or refuses it. A rule with a name (Rule) is an explicit one: all its conditions must hold.
type ClassRule struct {
	Rule   string `json:"rule,omitempty"`
	Reject bool   `json:"reject,omitempty"`
	Group  string `json:"group,omitempty"`
	// Transport and TLSPeerName are conditions of explicit rules.
	Transport   string `json:"transport,omitempty"`
	TLSPeerName string `json:"tls_peer_name,omitempty"`
	// Local is the listen address a packet must arrive on. For a trunk's rule it is set when the SBC listens on several addresses and binds
	// Addresses only (a source address that comes in on another link proves nothing), not Hosts.
	Local     string   `json:"local,omitempty"`
	Addresses []string `json:"addresses,omitempty"` // canonical IP addresses
	Networks  []string `json:"networks,omitempty"`  // canonical CIDRs, a single address as /32 or /128
	Hosts     []string `json:"hosts,omitempty"`     // host names in lower case: the addresses they resolve to
	// Members are the elements of a trunk's proxy sets that may send SIP (trusted.go), each with its ports and protocols. Local holds for them too.
	Members []TrustedAddress `json:"members,omitempty"`
	// Emergency says that a source in Addresses or Networks may mark a call as an emergency call. An address a host name resolved to never may.
	Emergency bool `json:"emergency,omitempty"`
}

// Plan compiles the configuration. It reads it only, and it is meaningful for a configuration that passes Validate.
func (c Config) Plan() Plan {
	p := Plan{Groups: []Group{}, Classification: []ClassRule{}, Routing: []RoutingRule{}}
	multi := len(c.Listen.All()) > 1
	for _, r := range c.Classification {
		p.Classification = append(p.Classification, r.compiled())
	}
	for _, t := range c.Trunks {
		r := ClassRule{Group: t.Name, Addresses: t.StaticAddresses(), Members: c.SIPMembers(t), Emergency: c.Emergency != nil}
		if multi {
			r.Local = t.Local(c.Listen)
		}
		if net.ParseIP(t.Host) == nil {
			r.Hosts = []string{strings.ToLower(t.Host)}
		}
		p.Groups = append(p.Groups, Group{Name: t.Name, Trunk: t.Name})
		p.Classification = append(p.Classification, r)
	}
	if len(c.Security.AllowedSources) > 0 {
		p.Groups = append(p.Groups, Group{Name: AllowedGroup})
		p.Classification = append(p.Classification, ClassRule{
			Group: AllowedGroup, Networks: c.Security.Canonical(), Hosts: c.Security.Hosts(),
			Emergency: c.Emergency != nil && c.Emergency.Mode() == EmergencyFromTrunksAndAllowed,
		})
	}
	for _, r := range c.Routing {
		p.Rules = append(p.Rules, r.clone())
	}
	for _, r := range c.NumberRules {
		p.Numbers = append(p.Numbers, r.clone())
	}
	if len(p.Rules)+len(p.Numbers) > 0 {
		p.EmergencyNumbers = c.emergencyNumbers()
	}
	for _, r := range c.Routes {
		p.Routing = append(p.Routing, RoutingRule{Name: r.Name, Prefix: r.Prefix, To: []string{r.Trunk}})
	}
	slices.SortStableFunc(p.Routing, func(a, b RoutingRule) int { return strings.Compare(a.Prefix, b.Prefix) })
	return p
}

// Hosts are the host names of the classification rules, sorted, each once.
func (p Plan) Hosts() []string {
	out := []string{}
	for _, r := range p.Classification {
		out = append(out, r.Hosts...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// EmergencySources are the addresses and networks whose emergency markers are honoured, in rule order, each once.
func (p Plan) EmergencySources() []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range p.Classification {
		if !r.Emergency {
			continue
		}
		for _, a := range slices.Concat(r.Addresses, r.Networks, eligibleMembers(r.Members)) {
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// eligibleMembers are the members that may mark emergency calls, written as EmergencySources lists them.
func eligibleMembers(members []TrustedAddress) []string {
	var out []string
	for _, m := range members {
		if !m.EmergencyEligible() {
			continue
		}
		if a := m.Single(); a != "" {
			out = append(out, a)
		} else {
			out = append(out, m.Network.String())
		}
	}
	return out
}
