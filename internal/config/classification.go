// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"net"
	"slices"
	"strings"
)

// Classification decides who may send the SBC an initial request. The explicit rules (classification[]) are read top down and the first whose
// conditions all hold decides; when none does, the trunks and security.allowed_sources decide, and whatever they do not know is refused. A rule
// matches what the connection proves (the source address, the transport, the listener, the client certificate), never what the message claims.

// Actions of a classification rule.
const (
	ClassAllow  = "allow"
	ClassReject = "reject"
)

// Bounds: each rule is a test on every initial request.
const (
	MaxClassificationRules = 64
	MaxClassSources        = 16
)

// ClassificationRule admits or refuses the requests that meet every condition it names.
type ClassificationRule struct {
	Name   string `json:"name"`
	Action string `json:"action"` // allow or reject
	// Sources are IP addresses or CIDRs. A rule needs them, or tls_peer_name.
	Sources []string `json:"sources,omitempty"`
	// Transport limits the rule to udp, tcp or tls; empty is any.
	Transport string `json:"transport,omitempty"`
	// LocalAddress limits the rule to requests that arrive on this listen address; empty is any.
	LocalAddress string `json:"local_address,omitempty"`
	// TLSPeerName limits the rule to TLS connections whose verified client certificate names this DNS name or IP address. The listener's TLS
	// context must verify client certificates (verify_client optional or required).
	TLSPeerName string `json:"tls_peer_name,omitempty"`
}

// compiled is the rule as the model holds it: canonical values, the transport a peer name implies, host bits checked. Errors leave out what is
// wrong: Validate reports it.
func (r ClassificationRule) compiled() ClassRule {
	out := ClassRule{Rule: r.Name, Reject: r.Action == ClassReject, Transport: r.Transport}
	if r.LocalAddress != "" {
		out.Local = CanonicalHost(r.LocalAddress)
	}
	if r.TLSPeerName != "" {
		out.TLSPeerName, out.Transport = strings.ToLower(CanonicalHost(r.TLSPeerName)), "tls"
	}
	for _, s := range r.Sources {
		if n, _, err := parseSource(s); err == nil && n != nil {
			out.Networks = append(out.Networks, n.String())
		}
	}
	return out
}

// conditionsCover says whether every request that meets the conditions of b, other than the source, also meets those of a.
func conditionsCover(a, b ClassRule) bool {
	return (a.Transport == "" || a.Transport == b.Transport) && (a.Local == "" || a.Local == b.Local) && (a.TLSPeerName == "" || a.TLSPeerName == b.TLSPeerName)
}

// networkWithin says whether every address of the network inner is in one of outer. All are canonical CIDRs.
func networkWithin(inner string, outer []string) bool {
	_, in, err := net.ParseCIDR(inner)
	if err != nil {
		return false
	}
	inOnes, inBits := in.Mask.Size()
	return slices.ContainsFunc(outer, func(o string) bool {
		_, n, err := net.ParseCIDR(o)
		if err != nil {
			return false
		}
		ones, bits := n.Mask.Size()
		return bits == inBits && ones <= inOnes && n.Contains(in.IP)
	})
}

// shadowed says whether the rules before r already take every request r could. It finds a source covered by one earlier network at a time, not by
// several together covering one network.
func shadowed(earlier []ClassRule, r ClassRule) bool {
	var nets []string
	for _, e := range earlier {
		if !conditionsCover(e, r) {
			continue
		}
		if len(e.Networks) == 0 {
			return true // it takes every source
		}
		nets = append(nets, e.Networks...)
	}
	if len(r.Networks) == 0 {
		return false
	}
	return !slices.ContainsFunc(r.Networks, func(n string) bool { return !networkWithin(n, nets) })
}

// takingRule is the rule that takes every request from the address a, or nil: the first whose sources hold it and that has no other condition. A rule
// with a condition takes only some of the address's requests, so it is passed over when it rejects, and ends the search when it admits.
func takingRule(rules []ClassRule, a string) *ClassRule {
	cidr := a + "/32"
	if isV6(a) {
		cidr = a + "/128"
	}
	for i, r := range rules {
		if len(r.Networks) != 0 && !networkWithin(cidr, r.Networks) {
			continue
		}
		if len(r.Networks) != 0 && r.Transport == "" && r.Local == "" && r.TLSPeerName == "" {
			return &rules[i]
		}
		if !r.Reject {
			return nil
		}
	}
	return nil
}

// refusesAll says whether the rules leave the trunk no request at all: from each of its static addresses, a reject rule without conditions is
// reached before any rule that admits something. A trunk with a host name is also trusted at whatever the name resolves to, which is not known here.
func refusesAll(rules []ClassRule, t Trunk) bool {
	if net.ParseIP(t.Host) == nil {
		return false
	}
	addresses := t.StaticAddresses()
	for _, a := range addresses {
		if r := takingRule(rules, a); r == nil || !r.Reject {
			return false
		}
	}
	return len(addresses) > 0
}

func (c Config) validateClassification() error {
	if len(c.Classification) > MaxClassificationRules {
		return bad("more than %d classification rules", MaxClassificationRules)
	}
	names := map[string]bool{}
	var rules []ClassRule
	for _, r := range c.Classification {
		if err := c.validateClassRule(r); err != nil {
			return err
		}
		if names[r.Name] {
			return bad("duplicate classification rule name %q", r.Name)
		}
		names[r.Name] = true
		compiled := r.compiled()
		if shadowed(rules, compiled) {
			return bad("classification rule %q is never reached: the rules before it take every request it could", r.Name)
		}
		rules = append(rules, compiled)
	}
	for _, t := range c.Trunks {
		if len(c.SIPMembers(t)) == 0 && refusesAll(rules, t) { // (what the members of a proxy set send is not all known here)
			return bad("the classification rules refuse every request of trunk %q: remove the trunk, or give the reject rule a condition", t.Name)
		}
	}
	return nil
}

func (c Config) validateClassRule(r ClassificationRule) error {
	switch {
	case !nameRe.MatchString(r.Name):
		return bad("classification rule name %q must match %s", r.Name, nameRe)
	case r.Action != ClassAllow && r.Action != ClassReject:
		return bad("classification rule %q: action must be %q or %q", r.Name, ClassAllow, ClassReject)
	case len(r.Sources) == 0 && r.TLSPeerName == "":
		return bad("classification rule %q needs sources or tls_peer_name", r.Name)
	case len(r.Sources) > MaxClassSources:
		return bad("classification rule %q has more than %d sources", r.Name, MaxClassSources)
	}
	seen := map[string]bool{}
	for _, s := range r.Sources {
		n, _, err := parseSource(s)
		if err != nil {
			return bad("classification rule %q: source %s: %v", r.Name, show(s), err)
		}
		if n == nil {
			return bad("classification rule %q: source %s must be an IP address or a CIDR", r.Name, show(s))
		}
		if !slices.ContainsFunc(c.Listen.All(), func(l string) bool { return isV6(l) == isV6(n.IP.String()) }) {
			return bad("classification rule %q: source %s is of an address family no listener has", r.Name, show(s))
		}
		if seen[n.String()] {
			return bad("classification rule %q lists source %s twice", r.Name, show(s))
		}
		seen[n.String()] = true
	}
	switch r.Transport {
	case "":
	case "udp", "tcp", "tls":
		if c.Listen.PortOf(r.Transport) == 0 {
			return bad("classification rule %q: there is no %s listener for its transport", r.Name, r.Transport)
		}
	default:
		return bad("classification rule %q: transport must be udp, tcp or tls", r.Name)
	}
	if r.LocalAddress != "" && !slices.Contains(c.Listen.All(), CanonicalHost(r.LocalAddress)) {
		return bad("classification rule %q: local_address %s is not a listen address", r.Name, show(r.LocalAddress))
	}
	if r.TLSPeerName == "" {
		return nil
	}
	switch {
	case !validHost(r.TLSPeerName, true):
		return bad("classification rule %q: tls_peer_name must be a DNS name or an IP address", r.Name)
	case r.Transport != "" && r.Transport != "tls":
		return bad("classification rule %q: tls_peer_name needs transport tls (or none)", r.Name)
	case c.Listen.TLSPort == 0:
		return bad("classification rule %q: tls_peer_name needs a TLS listener", r.Name)
	}
	verifies := slices.ContainsFunc(c.TLSContexts, func(tc TLSContext) bool { return tc.Name == c.Listen.TLSContext && tc.ClientVerification() != "off" })
	if !verifies {
		return bad("classification rule %q: tls_peer_name needs the listener's TLS context to verify client certificates (verify_client optional or required)", r.Name)
	}
	return nil
}
