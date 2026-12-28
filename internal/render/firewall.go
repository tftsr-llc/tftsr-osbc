// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/mediafw"
)

// FirewallPath is where the rules are installed on the SBC (the name in deploy's table is "osbc.nft").
const FirewallPath = "/etc/osbc-firewall/osbc.nft"

// FirewallTable is the nftables table the SBC owns. It is the only thing the rules touch: whatever else the host has loaded stays.
const FirewallTable = "osbc"

// The relay's port range (the port-min and port-max of the rtpengine template; a test keeps them equal).
const (
	MediaPortMin = config.MediaPortMin
	MediaPortMax = config.MediaPortMax
)

// Firewall renders the nftables rules of the network interface roles (docs/NETWORK.md, slice 2), or "" for a configuration without interfaces
// (the host's firewall is then not ours to change). The rules are keyed on the interface a packet came in on, not on its network: each link with
// a role has its own chain, and a packet from any other interface is dropped by the policy. Everything is written from parsed values (addresses
// through netip, names that matched the name pattern, numbers), never from a raw string of the configuration.
//
// The file creates the table, deletes it and makes it again, which nft applies as one transaction: there is no moment without rules, and a file nft
// refuses changes nothing.
func Firewall(c config.Config) string {
	if len(c.Interfaces) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("# " + FirewallPath + " -- generated from the interfaces of the configuration; a change here does not last.\n")
	b.WriteString("# Each link with a role has its own chain, selected by the interface a packet came in on; any other interface is dropped.\n")
	b.WriteString("table inet " + FirewallTable + "\n")
	b.WriteString("delete table inet " + FirewallTable + "\n")
	b.WriteString("table inet " + FirewallTable + " {\n")
	closed, names4, names6 := closedMedia(c)
	if closed {
		b.WriteString("\tcounter " + mediafw.Counter + " {\n\t}\n")
	}
	for _, f := range []struct {
		v6    bool
		typ   string
		names []string
	}{{false, "ipv4_addr", names4}, {true, "ipv6_addr", names6}} {
		for _, n := range f.names {
			fmt.Fprintf(&b, "\tset %s {\n\t\ttype %s\n\t}\n", mediafw.SetName(n, f.v6), f.typ)
		}
	}
	// priority -100, ahead of the media relay's input chain (priority 0): with the relay's kernel module it takes its packets in the kernel, and
	// a packet that this chain drops must not reach it. A chain at priority 0 would run in the order the two tables were loaded in, and that
	// changes each time this file is reloaded.
	b.WriteString("\tchain input {\n\t\ttype filter hook input priority -100; policy drop;\n")
	b.WriteString("\t\tiifname \"lo\" accept\n\t\tct state invalid drop\n")
	// before the established rule: a session that was open when the sources changed is not kept by it
	for _, l := range c.Interfaces {
		if l.Role == config.RoleManagement {
			for _, r := range managementGuards(c, l) {
				b.WriteString("\t\t" + r + "\n")
			}
		}
	}
	// before the established rule, for every link: a packet that comes in on a link for an address of the host that is not the link's own is dropped (the
	// weak host model of Linux would accept it), so that a flow of one link cannot be ridden by a spoofed source on another
	for _, l := range c.Interfaces {
		if l.Role == "" {
			continue
		}
		own4, own6 := ownAddresses(l)
		for _, s := range c.VirtualAddresses(l) {
			if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
				own4 = append(own4, s)
			} else if err == nil {
				own6 = append(own6, s)
			}
		}
		b.WriteString("\t\t" + weakHostGuard(l.Name, "ip", own4) + "\n")
		b.WriteString("\t\t" + weakHostGuard(l.Name, "ip6", append(own6, "fe80::/10")) + "\n")
	}
	b.WriteString("\t\tct state established,related accept\n")
	var chains strings.Builder
	n := 0
	for _, l := range c.Interfaces {
		if l.Role == "" {
			continue
		}
		fmt.Fprintf(&b, "\t\tiifname %q jump link_%d\n", l.Name, n)
		fmt.Fprintf(&chains, "\t# link %s: %s\n\tchain link_%d {\n", l.Name, l.Role, n)
		for _, r := range linkRules(c, l) {
			chains.WriteString("\t\t" + r + "\n")
		}
		chains.WriteString("\t}\n")
		n++
	}
	b.WriteString("\t}\n")
	// not a router for these links; forwarding between the host's other interfaces (containers with published ports) is not ours to stop
	var names []string
	for _, l := range c.Interfaces {
		if l.Role != "" {
			names = append(names, strconv.Quote(l.Name))
		}
	}
	if eg := captureEgress(c); len(eg) > 0 {
		b.WriteString("\t# the copy of the capture feeds leaves by the link its feed names and by no other\n\tchain output {\n\t\ttype filter hook output priority -100; policy accept;\n")
		for _, r := range eg {
			b.WriteString("\t\t" + r + "\n")
		}
		b.WriteString("\t}\n")
	}
	b.WriteString("\t# nothing is forwarded from or to the links of this model\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n")
	b.WriteString("\t\tiifname " + set(names) + " drop\n\t\toifname " + set(names) + " drop\n\t}\n")
	b.WriteString(chains.String())
	b.WriteString("}\n")
	if len(names4)+len(names6) > 0 {
		b.WriteString("# the addresses of the host names, kept by osbc-mediafw\ninclude \"" + mediafw.NamesDir + "/*.nft\"\n")
	}
	return b.String()
}

// sourceSets gives the members of the sets for sources, by family. A source inside another one is left out, and one that is there twice is there once: nft refuses a
// set in which two members overlap.
func sourceSets(sources []netip.Prefix) (v4, v6 []string) {
	sources = slices.Clone(sources)
	for i, p := range sources {
		sources[i] = p.Masked()
	}
	for i, p := range sources {
		if slices.ContainsFunc(sources[:i], func(o netip.Prefix) bool { return o == p }) ||
			slices.ContainsFunc(sources, func(o netip.Prefix) bool { return o.Bits() < p.Bits() && o.Contains(p.Addr()) }) {
			continue
		}
		if p.Addr().Is4() {
			v4 = append(v4, p.String())
		} else {
			v6 = append(v6, p.String())
		}
	}
	return v4, v6
}

// managementGuards drop, without looking at the connection's state, what reaches the management ports of the link from a source that is not allowed.
func managementGuards(c config.Config, l config.Interface) []string {
	ports := ports(l.HTTPSPortOrDefault(), l.SSHPortOrDefault())
	var own4, own6 []string
	for _, a := range l.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			if p.Addr().Is4() {
				own4 = append(own4, p.Addr().String())
			} else {
				own6 = append(own6, p.Addr().String())
			}
		}
	}
	for _, s := range c.VirtualAddresses(l) { // the management address of the pair is the link's own on the active node: the same sources, no others
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
			own4 = append(own4, s)
		} else if err == nil {
			own6 = append(own6, s)
		}
	}
	s4, s6 := sourceSets(l.ManagementSources())
	var out []string
	for _, f := range []struct {
		fam      string
		own, src []string
	}{{"ip", own4, s4}, {"ip6", own6, s6}} {
		switch {
		case len(f.own) == 0:
		case len(f.src) == 0:
			out = append(out, fmt.Sprintf("iifname %q %s daddr %s tcp dport %s drop", l.Name, f.fam, set(f.own), ports))
		default:
			out = append(out, fmt.Sprintf("iifname %q %s daddr %s tcp dport %s %s saddr != %s drop", l.Name, f.fam, set(f.own), ports, f.fam, set(f.src)))
		}
	}
	return append(out, snmpGuards(c, l)...)
}

// snmpRules are what the management link lets in for the SNMPv3 agent and, as guards, what is dropped before the connection's state is looked at: the port of the agent
// on its own addresses, for the listed sources alone.
// The accept rule has a limit, because it is what makes new entries in the connection table that the calls share: packets with the address of a manager and another port
// each could fill it. A flow that got an answer is let in before this rule while its entry
// lasts, so a manager needs one of the 1000 a second for each port it asks from. In a flood it shares them with whoever sends with its address.
func snmpRules(c config.Config) (accept, guard []string) {
	own, shared := c.SNMPAddresses()
	if shared != "" {
		own = append(own, shared)
	}
	if len(own) == 0 {
		return nil, nil
	}
	port := c.SNMP.PortOrDefault()
	link := c.Management().Name
	from4, from6 := sourceSets(c.SNMP.Sources())
	for _, v6 := range []bool{false, true} {
		fam, from := "ip", from4
		if v6 {
			fam, from = "ip6", from6
		}
		var to []string
		for _, s := range own {
			if a, err := netip.ParseAddr(s); err == nil && a.Is6() == v6 {
				to = append(to, a.String())
			}
		}
		if len(to) == 0 || len(from) == 0 {
			continue
		}
		accept = append(accept, fmt.Sprintf("%s saddr %s %s daddr %s udp dport %d limit rate 1000/second burst 2000 packets accept", fam, set(from), fam, set(to), port))
		guard = append(guard, fmt.Sprintf("iifname %q %s daddr %s udp dport %d %s saddr != %s drop", link, fam, set(to), port, fam, set(from)))
	}
	return accept, guard
}

func snmpGuards(c config.Config, l config.Interface) []string {
	if c.SNMP == nil || l.Role != config.RoleManagement {
		return nil
	}
	_, guard := snmpRules(c)
	return guard
}

// linkRules are the rules of one link's chain: ping and neighbour discovery on every link, then what the role allows. A packet that matches none
// is dropped at the end of the chain.
func linkRules(c config.Config, l config.Interface) []string {
	rules := []string{
		"icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } limit rate 100/second burst 200 packets accept",
		"icmpv6 type { echo-request, destination-unreachable, packet-too-big, time-exceeded, parameter-problem } limit rate 100/second burst 200 packets accept",
		"icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept",
		// a querier on a switch with MLD snooping must hear us, or it stops sending the neighbour solicitations for our addresses (RFC 4890)
		"icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } ip6 saddr fe80::/10 ip6 hoplimit 1 accept",
	}
	rules = append(spoofGuard(c, l), rules...)
	if l.Gateway6 != "" { // an IPv6 router is expected here; a router advertisement on any other link is not taken (it would give a default route)
		rules = append(rules, "icmpv6 type nd-router-advert accept")
	}
	own4, own6 := linkAddresses(c, l)
	switch l.Role {
	case config.RoleManagement:
		ports := ports(l.HTTPSPortOrDefault(), l.SSHPortOrDefault())
		s4, s6 := sourceSets(l.ManagementSources())
		if len(s4) > 0 && len(own4) > 0 {
			rules = append(rules, fmt.Sprintf("ip saddr %s ip daddr %s tcp dport %s accept", set(s4), set(addrStrings(own4)), ports))
		}
		if len(s6) > 0 && len(own6) > 0 {
			rules = append(rules, fmt.Sprintf("ip6 saddr %s ip6 daddr %s tcp dport %s accept", set(s6), set(addrStrings(own6)), ports))
		}
		if c.SNMP != nil {
			accept, _ := snmpRules(c)
			rules = append(rules, accept...)
		}
	case config.RoleService:
		if len(l.Carries) == 0 || carries(l, config.CarriesSignaling) {
			rules = append(rules, signalingRules(c, own4, own6)...)
		}
		if carriesMediaPorts(l) {
			rules = append(rules, mediaRules(c, own4, own6)...)
		}
	case config.RoleHA:
		// nothing but ping and neighbour discovery, and the heartbeats of the pair (below)
	}
	// the heartbeats of the pair: from the peer's address on this link's path to this node's address on it, to the heartbeat port, and nothing else from the peer
	if c.HA != nil {
		switch l.Role {
		case config.RoleHA:
			rules = append(rules, syncRule(c.HA.Link, own4, own6)...) // before the heartbeat rule, which stays the last
			rules = append(rules, callRule(c.HA.Link, own4, own6)...)
			rules = append(rules, sessionRule(c.HA.Link, own4, own6)...)
			rules = append(rules, heartbeatRule(c.HA.Link, own4, own6)...)
		case config.RoleManagement:
			rules = append(rules, heartbeatRule(c.HA.Second, own4, own6)...)
		}
	}
	return append(rules, "drop")
}

func carries(l config.Interface, what string) bool {
	for _, w := range l.Carries {
		if w == what {
			return true
		}
	}
	return false
}

// signalingRules lets the SIP ports (and the MSRP relay's port, with the msrp section) in on every listen address that is one of this link's.
func signalingRules(c config.Config, own4, own6 []netip.Addr) []string {
	var out []string
	for _, la := range c.Listen.All() {
		a, err := netip.ParseAddr(la)
		if err != nil {
			continue
		}
		fam, own := "ip", own4
		if a.Is6() {
			fam, own = "ip6", own6
		}
		if !contains(own, a) {
			continue
		}
		if c.Listen.UDPPort != 0 {
			out = append(out, fmt.Sprintf("%s daddr { %s } udp dport %d accept", fam, a, c.Listen.UDPPort))
		}
		if t := ports(c.Listen.TCPPort, c.Listen.TLSPort); t != "" {
			out = append(out, fmt.Sprintf("%s daddr { %s } tcp dport %s accept", fam, a, t))
		}
		if c.MSRP != nil {
			out = append(out, fmt.Sprintf("%s daddr { %s } tcp dport %d accept", fam, a, c.MSRP.RelayPort()))
			if c.MSRP.Secure() {
				out = append(out, fmt.Sprintf("%s daddr { %s } tcp dport %d accept", fam, a, c.MSRP.SecurePort()))
			}
		}
	}
	return out
}

// mediaRules lets the relay's port range in on the media addresses that are this link's. An address whose users all say where their audio comes from is closed:
// only they are let in, and the rest is counted and dropped. Else it is open. A party the relay already sends to is let in before these rules, as an established
// flow.
func mediaRules(c config.Config, own4, own6 []netip.Addr) []string {
	var m4, m6, limited, drops []string
	for _, s := range c.RTPEngine.MediaAddresses {
		a, err := netip.ParseAddr(config.CanonicalHost(s))
		if err != nil {
			continue
		}
		own, fam, all := own4, "ip", &m4
		if a.Is6() {
			own, fam, all = own6, "ip6", &m6
		}
		if !contains(own, a) {
			continue
		}
		f := mediaLimit(c, a)
		if f == nil {
			*all = append(*all, a.String())
			continue
		}
		to := fmt.Sprintf("%s daddr { %s }", fam, a)
		dport := fmt.Sprintf("udp dport %d-%d", MediaPortMin, MediaPortMax)
		if len(f.nets) > 0 {
			limited = append(limited, fmt.Sprintf("%s saddr %s %s %s accept", fam, set(f.nets), to, dport))
		}
		for _, p := range f.extra {
			from := p.Network
			if p.Host != "" {
				from = "@" + mediafw.SetName(p.Host, a.Is6())
			}
			sport := ""
			if len(p.Ports) > 0 {
				ranges := make([]string, len(p.Ports))
				for k, r := range p.Ports {
					ranges[k] = r.String()
				}
				sport = "udp sport " + set(ranges) + " "
			}
			limited = append(limited, fmt.Sprintf("%s saddr %s %s %s%s accept", fam, from, to, sport, dport))
		}
		drops = append(drops, fmt.Sprintf("%s %s counter name %q drop", to, dport, mediafw.Counter))
	}
	var out []string
	if len(m4) > 0 {
		out = append(out, fmt.Sprintf("ip daddr %s udp dport %d-%d accept", set(m4), MediaPortMin, MediaPortMax))
	}
	if len(m6) > 0 {
		out = append(out, fmt.Sprintf("ip6 daddr %s udp dport %d-%d accept", set(m6), MediaPortMin, MediaPortMax))
	}
	return append(append(out, limited...), drops...)
}

// closedMedia says whether the rules of c close a media address, and which host names they take from, by family.
func closedMedia(c config.Config) (closed bool, names4, names6 []string) {
	for _, s := range c.RTPEngine.MediaAddresses {
		a, err := netip.ParseAddr(config.CanonicalHost(s))
		if err != nil {
			continue
		}
		served, f := mediaAccepts(c, a)
		if !served || f == nil {
			continue
		}
		closed = true
		for _, p := range f.extra {
			switch {
			case p.Host == "":
			case a.Is6():
				names6 = append(names6, p.Host)
			default:
				names4 = append(names4, p.Host)
			}
		}
	}
	slices.Sort(names4)
	slices.Sort(names6)
	return closed, slices.Compact(names4), slices.Compact(names6)
}

// MediaFilterWanted says whether the rules of c close a media address: osbc-mediafw then keeps their names current and counts what they refuse.
func MediaFilterWanted(c config.Config) bool {
	closed, _, _ := closedMedia(c)
	return len(c.Interfaces) > 0 && closed
}

// mediaFilterFile is the file of osbc-mediafw, "" where the rules close nothing.
func mediaFilterFile(c config.Config) (string, error) {
	closed, names4, names6 := closedMedia(c)
	if !closed {
		return "", nil
	}
	b, err := json.Marshal(mediafw.Config{Names4: names4, Names6: names6})
	return string(b) + "\n", err
}

func contains(l []netip.Addr, a netip.Addr) bool {
	for _, x := range l {
		if x == a {
			return true
		}
	}
	return false
}

func addrStrings(l []netip.Addr) []string {
	out := make([]string, len(l))
	for i, a := range l {
		out[i] = a.String()
	}
	return out
}

// set writes a list as an nftables set, in the order it is given.
func set(l []string) string { return "{ " + strings.Join(l, ", ") + " }" }

// ports writes the distinct non-zero ports, ascending: one port alone, several as a set; "" for none.
func ports(p ...int) string {
	var l []int
	for _, x := range p {
		if x != 0 && !containsInt(l, x) {
			l = append(l, x)
		}
	}
	sort.Ints(l)
	switch len(l) {
	case 0:
		return ""
	case 1:
		return strconv.Itoa(l[0])
	}
	s := make([]string, len(l))
	for i, x := range l {
		s[i] = strconv.Itoa(x)
	}
	return set(s)
}

func containsInt(l []int, x int) bool {
	for _, y := range l {
		if y == x {
			return true
		}
	}
	return false
}

// ownAddresses are the addresses of a link by family, as strings.
func ownAddresses(l config.Interface) (v4, v6 []string) {
	for _, a := range l.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			if p.Addr().Is4() {
				v4 = append(v4, p.Addr().String())
			} else {
				v6 = append(v6, p.Addr().String())
			}
		}
	}
	return v4, v6
}

// weakHostGuard drops what came in on the link for an address of this host that is not one of the link's own (fib: an address of the host, as opposed to a
// multicast or broadcast one, which neighbour discovery and the routers' protocols need).
func weakHostGuard(link, family string, own []string) string {
	if len(own) == 0 {
		return fmt.Sprintf("iifname %q meta nfproto %s fib daddr type local drop", link, map[string]string{"ip": "ipv4", "ip6": "ipv6"}[family])
	}
	return fmt.Sprintf("iifname %q fib daddr type local %s daddr != %s drop", link, family, set(own))
}

// heartbeatRule lets the peer's heartbeats in on one path: only when the local address of the path is one of the link's own, and only from the peer's address.
func heartbeatRule(p config.HAPath, own4, own6 []netip.Addr) []string {
	return peerUDPRule(p, own4, own6, config.HAHeartbeatPort)
}

// callRule lets the peer's copy of the calls (Kamailio's replication of dialogs and call slots) in on the HA link: the same shape as the heartbeat rule, on
// the replication port.
func callRule(p config.HAPath, own4, own6 []netip.Addr) []string {
	return peerUDPRule(p, own4, own6, DMQPort)
}

// peerUDPRule is one UDP flow between the two ends of a path, from the peer's port to this node's, the same number on both.
func peerUDPRule(p config.HAPath, own4, own6 []netip.Addr, port int) []string {
	local, err1 := netip.ParseAddr(p.Local)
	peer, err2 := netip.ParseAddr(p.Peer)
	if err1 != nil || err2 != nil || local.Is4() != peer.Is4() || local.Zone() != "" || peer.Zone() != "" { // a zone may hold any text: it is no part of a path
		return nil
	}
	fam, own := "ip", own4
	if local.Is6() {
		fam, own = "ip6", own6
	}
	if !contains(own, local) {
		return nil
	}
	return []string{fmt.Sprintf("%s saddr %s %s daddr %s udp sport %d udp dport %d accept", fam, peer, fam, local, port, port)}
}

// syncRule lets the peer open the connection on which the pair's configuration travels (the HA link only): from the peer's address on the path to this node's
// address on it, to the sync port. What comes back on a connection this node opened is let in as any established flow.
func syncRule(p config.HAPath, own4, own6 []netip.Addr) []string {
	return peerTCPRule(p, own4, own6, config.HASyncPort)
}

// sessionRule lets the peer's relay write its sessions into this node's database (the HA link only): the same shape as the sync rule, to the database's port.
func sessionRule(p config.HAPath, own4, own6 []netip.Addr) []string {
	return peerTCPRule(p, own4, own6, ValkeyPort)
}

// peerTCPRule is the opening of one TCP connection by the peer, on one path: from the peer's address to this node's address on it, to one port, new connections only.
func peerTCPRule(p config.HAPath, own4, own6 []netip.Addr, port int) []string {
	local, err1 := netip.ParseAddr(p.Local)
	peer, err2 := netip.ParseAddr(p.Peer)
	if err1 != nil || err2 != nil || local.Is4() != peer.Is4() || local.Zone() != "" || peer.Zone() != "" { // a zone may hold any text: it is no part of a path
		return nil
	}
	fam, own := "ip", own4
	if local.Is6() {
		fam, own = "ip6", own6
	}
	if !contains(own, local) {
		return nil
	}
	return []string{fmt.Sprintf("%s saddr %s %s daddr %s tcp dport %d ct state new accept", fam, peer, fam, local, port)}
}

// spoofGuard drops, first in the chain of the link (a packet of an established flow has already been let in by the input chain, and the guard for another address of this host runs before that), a packet that claims an address of the peer on a link that is not the link of that path: the peer's replication and its
// heartbeats are told from others by their source address, and a host on a service link could write it into its own packets.
func spoofGuard(c config.Config, l config.Interface) []string {
	if c.HA == nil {
		return nil
	}
	var out []string
	for _, p := range []struct {
		role string
		path config.HAPath
	}{{config.RoleHA, c.HA.Link}, {config.RoleManagement, c.HA.Second}} {
		a, err := netip.ParseAddr(p.path.Peer)
		if err != nil || a.Zone() != "" || l.Role == p.role {
			continue
		}
		fam := "ip"
		if a.Is6() {
			fam = "ip6"
		}
		out = append(out, fmt.Sprintf("%s saddr %s drop", fam, a))
	}
	return out
}

// linkAddresses are the link's own addresses: a packet for another address of this host is not for this link (the host accepts it on any link otherwise).
func linkAddresses(c config.Config, l config.Interface) (own4, own6 []netip.Addr) {
	for _, a := range l.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			if p.Addr().Is4() {
				own4 = append(own4, p.Addr())
			} else {
				own6 = append(own6, p.Addr())
			}
		}
	}
	for _, s := range c.VirtualAddresses(l) { // on the active node the virtual addresses of the link are its own
		if a, err := netip.ParseAddr(s); err == nil {
			if a.Is4() {
				own4 = append(own4, a)
			} else {
				own6 = append(own6, a)
			}
		}
	}
	return own4, own6
}

// carriesMediaPorts says whether the rules of the link let the relay's ports in.
func carriesMediaPorts(l config.Interface) bool {
	return l.Role == config.RoleService && (len(l.Carries) == 0 || carries(l, config.CarriesMedia))
}

// mediaFilter is what is let in at a closed media address: networks from any port, and the rest (config.MediaExtra).
type mediaFilter struct {
	nets  []string
	extra []config.MediaPeer
}

// mediaLimit is what the rules let reach the relay's ports of a media address, or nil when they let everybody.
func mediaLimit(c config.Config, a netip.Addr) *mediaFilter {
	nets, open := c.MediaPeers(a.String())
	f := &mediaFilter{nets: nets, extra: c.MediaExtra(a.String())}
	if len(open) > 0 || len(f.nets)+len(f.extra) == 0 {
		return nil
	}
	return f
}

// mediaAccepts says whether the firewall of c lets anybody reach the relay's ports of the media address, and from where (nil: from everywhere). A
// configuration without interfaces has no firewall of ours.
func mediaAccepts(c config.Config, a netip.Addr) (bool, *mediaFilter) {
	if len(c.Interfaces) == 0 {
		return true, nil
	}
	for _, l := range c.Interfaces {
		if own4, own6 := linkAddresses(c, l); carriesMediaPorts(l) && (contains(own4, a) || contains(own6, a)) {
			return true, mediaLimit(c, a)
		}
	}
	return false, nil
}

// NarrowsMedia says whether the firewall of to stops audio that the firewall of from lets reach the relay of this host: media closed or narrowed, or anything
// else that does the same (the last user of a media address that does not say where its audio comes from is gone). The firewall takes it at once, for the calls
// that are up too. (What a host name resolves to changes without a change of the configuration: that is not this.)
func NarrowsMedia(from, to config.Config) bool {
	if !LocalRelay(from) {
		return false
	}
	return slices.ContainsFunc(from.RTPEngine.MediaAddresses, func(s string) bool {
		a, err := netip.ParseAddr(config.CanonicalHost(s))
		if err != nil {
			return false
		}
		was, old := mediaAccepts(from, a)
		is, now := mediaAccepts(to, a)
		switch {
		case !was:
			return false
		case !is:
			return true
		case now == nil:
			return false
		case old == nil:
			return true
		}
		return slices.ContainsFunc(old.all(), func(p config.MediaPeer) bool {
			return !slices.ContainsFunc(now.all(), func(q config.MediaPeer) bool { return covers(q, p) })
		})
	})
}

// all are the networks and the rest, as one list.
func (f *mediaFilter) all() []config.MediaPeer {
	out := slices.Clone(f.extra)
	for _, n := range f.nets {
		out = append(out, config.MediaPeer{Network: n})
	}
	return out
}

// covers says whether everything that p lets in q lets in too.
func covers(q, p config.MediaPeer) bool {
	if p.Host != q.Host || p.Host == "" && !inside(p.Network, []string{q.Network}) {
		return false
	}
	return len(q.Ports) == 0 || len(p.Ports) > 0 && !slices.ContainsFunc(p.Ports, func(r config.PortRange) bool {
		return !slices.ContainsFunc(q.Ports, func(o config.PortRange) bool { return o.From <= r.From && o.To >= r.To })
	})
}

// inside says whether the network is within one of the others.
func inside(network string, others []string) bool {
	n, err := netip.ParsePrefix(network)
	return err == nil && slices.ContainsFunc(others, func(s string) bool {
		o, err := netip.ParsePrefix(s)
		return err == nil && o.Bits() <= n.Bits() && o.Contains(n.Addr())
	})
}
