// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// The trusted addresses of a trunk, in one model: what is written for the trunk (its host, alternates, sources and media_networks) and the elements of the proxy sets
// it names. Every check of who a packet comes from reads it (TrustedAddresses and what is made of it below). A proxy set only adds: an element never takes away, by a
// port or a protocol it has, what the trunk's own fields trust.
//
// An element that is one address with one port and one SIP transport is also enough to send calls to; nothing does that yet.

// ProxySet is a named list of addresses that trunks trust for their traffic.
type ProxySet struct {
	Name     string         `json:"name"`
	Elements []ProxyElement `json:"elements"`
}

// ProxyElement is one member of a proxy set.
type ProxyElement struct {
	// Address is an IP address, a CIDR with no host bits set, or a host name.
	Address string `json:"address"`
	// Ports are the source ports it sends from ("5060" or "16384-32767"); empty is any.
	Ports []string `json:"ports,omitempty"`
	// Protocols are what it may send (the Protocol words); empty is any.
	Protocols []string `json:"protocols,omitempty"`
}

// Bounds of the proxy sets. MaxProxyMembers counts an element once for every trunk that names its set, and MaxProxyTests those of them that are not one address
// for every SIP transport and port: each of those is a test in the signalling script on initial requests.
const (
	MaxProxySets      = 64
	MaxProxyElements  = 32
	MaxElementPorts   = 8
	MaxTrunkProxySets = 8
	MaxProxyMembers   = 512
	MaxProxyTests     = 256
)

// Protocols is a set of the kinds of traffic.
type Protocols uint8

// The kinds of traffic of an element.
const (
	ProtoSIPUDP Protocols = 1 << iota
	ProtoSIPTCP
	ProtoSIPTLS
	ProtoRTP // RTP and RTCP, SRTP too
	ProtoT38
	ProtoMSRP // MSRP and MSRPS

	ProtoSIP   = ProtoSIPUDP | ProtoSIPTCP | ProtoSIPTLS
	ProtoMedia = ProtoRTP | ProtoT38
	ProtoAll   = ProtoSIP | ProtoMedia | ProtoMSRP
)

// protocolNames are the words of protocols, in the order of the bits.
var protocolNames = []string{"sip-udp", "sip-tcp", "sip-tls", "rtp", "t38", "msrp"}

// Names are the words of the set.
func (p Protocols) Names() []string {
	var out []string
	for i, n := range protocolNames {
		if p&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}

// PortRange is a range of ports, both ends in it.
type PortRange struct {
	From int `json:"from"`
	To   int `json:"to"`
}

// String is the range as it is written.
func (r PortRange) String() string {
	if r.From == r.To {
		return strconv.Itoa(r.From)
	}
	return strconv.Itoa(r.From) + "-" + strconv.Itoa(r.To)
}

func parsePorts(s string) (PortRange, bool) {
	a, b, ranged := strings.Cut(s, "-")
	number := func(s string) (int, bool) {
		n, err := strconv.Atoi(s)
		return n, err == nil && strconv.Itoa(n) == s && validPort(n)
	}
	from, ok := number(a)
	if !ranged {
		return PortRange{from, from}, ok
	}
	to, ok2 := number(b)
	return PortRange{from, to}, ok && ok2 && from < to
}

// TrustedAddress is one entry of the model: a network (a single address is a /32 or /128) or a host name, the source ports and the kinds of traffic.
type TrustedAddress struct {
	Network netip.Prefix `json:"network,omitzero"`
	Host    string       `json:"host,omitempty"` // in lower case: the addresses it resolves to
	// Ports are empty for any. They hold for what comes over UDP (SIP and media), never for the source port of a TCP or TLS connection.
	Ports     []PortRange `json:"ports,omitempty"`
	Protocols Protocols   `json:"protocols"`
	// ProxySet names the set of an element; empty for what the trunk's own fields say.
	ProxySet string `json:"proxy_set,omitempty"`
}

// Single is the address of an entry that is one address, else "".
func (a TrustedAddress) Single() string {
	if a.Host != "" || !a.Network.IsValid() || !a.Network.IsSingleIP() {
		return ""
	}
	return a.Network.Addr().String()
}

// Plain says that the entry is one address trusted for SIP over every transport from every port.
func (a TrustedAddress) Plain() bool {
	return a.Single() != "" && len(a.Ports) == 0 && a.Protocols&ProtoSIP == ProtoSIP
}

// EmergencyEligible says whether calls from the entry may be marked as emergency calls: a written address or a network no wider than the allowed ones may be.
func (a TrustedAddress) EmergencyEligible() bool {
	if a.Host != "" || !a.Network.IsValid() || a.Protocols&ProtoSIP == 0 {
		return false
	}
	least := MinEmergencyPrefix4
	if a.Network.Addr().Is6() {
		least = MinEmergencyPrefix6
	}
	return a.Network.Bits() >= least
}

// elementOf reads an element. The configuration has passed Validate, or the error says what is wrong.
func elementOf(set string, e ProxyElement) (TrustedAddress, error) {
	out := TrustedAddress{ProxySet: set, Protocols: ProtoAll}
	who := "proxy set \"" + set + "\": address " + show(e.Address)
	n, host, err := parseSource(e.Address)
	switch {
	case err != nil:
		return out, bad("%s must be an IP address, a CIDR with no host bits set or a host name", who)
	case n == nil:
		if !validHost(host, false) {
			return out, bad("%s is not a host name another host can have", who)
		}
		out.Host = host
	default:
		p, err := netip.ParsePrefix(n.String())
		if err != nil || p.Bits() == 0 || p.Addr().IsLoopback() {
			return out, bad("%s must be a specific address or network (not every address, not loopback)", who)
		}
		if ip := net.ParseIP(e.Address); ip == nil {
			if written, err := netip.ParsePrefix(e.Address); err != nil || written.Masked() != written {
				return out, bad("%s has host bits set", who)
			}
		}
		out.Network = p
	}
	if len(e.Ports) > MaxElementPorts {
		return out, bad("%s has more than %d ports", who, MaxElementPorts)
	}
	for _, s := range e.Ports {
		r, ok := parsePorts(s)
		if !ok {
			return out, bad("%s: port %s must be a port (1 to 65535) or a range of them (low-high)", who, show(s))
		}
		if slices.Contains(out.Ports, r) {
			return out, bad("%s lists port %s twice", who, s)
		}
		out.Ports = append(out.Ports, r)
	}
	if len(e.Protocols) > 0 {
		out.Protocols = 0
	}
	for _, s := range e.Protocols {
		i := slices.Index(protocolNames, s)
		if i < 0 {
			return out, bad("%s: protocol %s must be one of %s", who, show(s), strings.Join(protocolNames, ", "))
		}
		if out.Protocols&(1<<i) != 0 {
			return out, bad("%s lists protocol %s twice", who, s)
		}
		out.Protocols |= 1 << i
	}
	return out, nil
}

// TrustedAddresses is the model of a trunk: its own SIP addresses (StaticAddresses), its host name, its media_networks and the elements of its proxy sets, in
// this order. It is meaningful for a configuration that passes Validate.
func (c Config) TrustedAddresses(t Trunk) []TrustedAddress {
	var out []TrustedAddress
	network := func(s string, p Protocols) {
		if n, _, err := parseSource(s); err == nil && n != nil {
			if prefix, err := netip.ParsePrefix(n.String()); err == nil {
				out = append(out, TrustedAddress{Network: prefix, Protocols: p})
			}
		}
	}
	for _, a := range t.StaticAddresses() {
		network(a, ProtoSIP|ProtoMSRP)
	}
	if t.Host != "" && net.ParseIP(t.Host) == nil {
		out = append(out, TrustedAddress{Host: strings.ToLower(t.Host), Protocols: ProtoSIP | ProtoMSRP})
	}
	for _, s := range t.MediaNetworks {
		network(s, ProtoMedia)
	}
	return append(out, c.Members(t)...)
}

// Members are the entries of the model that come from the trunk's proxy sets.
func (c Config) Members(t Trunk) []TrustedAddress {
	var out []TrustedAddress
	for _, name := range t.ProxySets {
		for _, s := range c.ProxySets {
			if s.Name != name {
				continue
			}
			for _, e := range s.Elements {
				if a, err := elementOf(s.Name, e); err == nil {
					out = append(out, a)
				}
			}
		}
	}
	return out
}

// SIPMembers are the members that may send SIP.
func (c Config) SIPMembers(t Trunk) []TrustedAddress {
	return slices.DeleteFunc(c.Members(t), func(a TrustedAddress) bool { return a.Protocols&ProtoSIP == 0 })
}

// SIPAddresses are the single addresses the trunk's SIP may come from, in canonical form, each once: StaticAddresses and the members that are one address.
func (c Config) SIPAddresses(t Trunk) []string {
	return addMembers(t.StaticAddresses(), c.Members(t), ProtoSIP)
}

// MSRPAddresses are the addresses the MSRP relay lets connect for the trunk. It takes single addresses only.
func (c Config) MSRPAddresses(t Trunk) []string {
	return addMembers(t.StaticAddresses(), c.Members(t), ProtoMSRP)
}

func addMembers(out []string, members []TrustedAddress, p Protocols) []string {
	for _, m := range members {
		if a := m.Single(); a != "" && m.Protocols&p != 0 && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// sipNetworks are every network the trunk's SIP may come from.
func (c Config) sipNetworks(t Trunk) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range c.TrustedAddresses(t) {
		if a.Host == "" && a.Protocols&ProtoSIP != 0 {
			out = append(out, a.Network)
		}
	}
	return out
}

// sharesSource says whether a source of SIP can be either trunk's: their networks overlap, or a host name of a proxy set is in both. (The host names of two trunks
// are not held against each other: what they resolve to is not known here.)
func (c Config) sharesSource(a, b Trunk) bool {
	bn := c.sipNetworks(b)
	if slices.ContainsFunc(c.sipNetworks(a), func(p netip.Prefix) bool { return slices.ContainsFunc(bn, p.Overlaps) }) {
		return true
	}
	bm := c.SIPMembers(b)
	return slices.ContainsFunc(c.SIPMembers(a), func(m TrustedAddress) bool {
		return m.Host != "" && slices.ContainsFunc(bm, func(o TrustedAddress) bool { return o.Host == m.Host })
	})
}

// ProxyHosts are the host names of the proxy sets the trunks name, sorted, each once.
func (c Config) ProxyHosts() []string {
	var out []string
	for _, t := range c.Trunks {
		for _, m := range c.Members(t) {
			if m.Host != "" {
				out = append(out, m.Host)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (c Config) validateProxySets() error {
	if len(c.ProxySets) > MaxProxySets {
		return bad("more than %d proxy sets", MaxProxySets)
	}
	sets := map[string][]TrustedAddress{}
	for _, s := range c.ProxySets {
		switch {
		case !nameRe.MatchString(s.Name):
			return bad("proxy set name %s must match %s", show(s.Name), nameRe)
		case sets[s.Name] != nil:
			return bad("duplicate proxy set name %q", s.Name)
		case len(s.Elements) == 0:
			return bad("proxy set %q has no element", s.Name)
		case len(s.Elements) > MaxProxyElements:
			return bad("proxy set %q has more than %d elements", s.Name, MaxProxyElements)
		}
		seen := map[string]bool{}
		for _, e := range s.Elements {
			a, err := elementOf(s.Name, e)
			if err != nil {
				return err
			}
			slices.SortFunc(a.Ports, func(x, y PortRange) int { return x.From - y.From })
			key := a.Network.String() + a.Host + " " + strconv.Itoa(int(a.Protocols))
			for _, r := range a.Ports {
				key += " " + r.String()
			}
			if seen[key] {
				return bad("proxy set %q lists the element %s twice", s.Name, show(e.Address))
			}
			seen[key] = true
			sets[s.Name] = append(sets[s.Name], a)
		}
	}
	members, tests := 0, 0
	for _, t := range c.Trunks {
		if len(t.ProxySets) > MaxTrunkProxySets {
			return bad("trunk %q names more than %d proxy sets", t.Name, MaxTrunkProxySets)
		}
		local := t.Local(c.Listen)
		for i, name := range t.ProxySets {
			if sets[name] == nil {
				return bad("trunk %q: there is no proxy set %s", t.Name, show(name))
			}
			if slices.Contains(t.ProxySets[:i], name) {
				return bad("trunk %q names proxy set %q twice", t.Name, name)
			}
			for _, a := range sets[name] {
				members++
				if !a.Plain() {
					tests++
				}
				if a.Host != "" {
					continue
				}
				if a.Network.Addr().Is6() != isV6(local) {
					return bad("trunk %q: proxy set %q has an address (%s) of another family than the address the trunk is called from (%s)", t.Name, name, a.Network, local)
				}
				if s := a.Single(); s != "" && slices.Contains(c.Listen.All(), s) {
					return bad("trunk %q: proxy set %q lists %s, the SBC's own address", t.Name, name, s)
				}
			}
		}
	}
	if members > MaxProxyMembers {
		return bad("the trunks use %d proxy set elements together, more than %d", members, MaxProxyMembers)
	}
	if tests > MaxProxyTests {
		return bad("the trunks use %d proxy set elements that are a network, a host name or limited to ports or protocols, more than %d", tests, MaxProxyTests)
	}
	return nil
}
