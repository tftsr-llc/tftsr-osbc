// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"slices"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The members of proxy sets in the signalling script (config/trusted.go). A member that is one address for every SIP transport and port goes into the tables of the
// source checks as a trunk's own address does; every other one is a test of its own. A host name is held against the table dnsby, which the resolver fills with
// "NAME::ADDRESS" (internal/hostdns), so that the member's ports and protocols hold for its addresses.

// source names the variables of the script that say where something is from. Without port and proto only the address is held against a member: a stored address
// (a call's caller) and the far side of a traced message have no more than that.
type source struct{ addr, port, proto string }

// packetSource is the source of the packet in hand.
var packetSource = source{"$si", "$sp", "$pr"}

// trunkTests are the conditions, any of which says that the source is the trunk's: its written addresses, then the members of its proxy sets that may send SIP.
// Everything in the script that asks which trunk a source is goes by them. (What may steer a call, fromTrunk, leaves host names out.)
func trunkTests(c config.Config, t config.Trunk, s source) []string {
	var out []string
	for _, ip := range sourcesOf(t) {
		out = append(out, fmt.Sprintf("%s == \"%s\"", s.addr, ip))
	}
	return append(out, memberSourceTests(c, t, s)...)
}

// memberSourceTests are the conditions of trunkTests that the members add to the written addresses.
func memberSourceTests(c config.Config, t config.Trunk, s source) []string {
	var out []string
	written := sourcesOf(t)
	for _, m := range c.SIPMembers(t) {
		if m.Plain() && slices.Contains(written, m.Single()) {
			continue
		}
		if cond := sourceCond(m, s); !slices.Contains(out, cond) {
			out = append(out, cond)
		}
	}
	return out
}

// memberCond is the condition that the packet comes from the member.
func memberCond(m config.TrustedAddress) string { return sourceCond(m, packetSource) }

// sourceCond is the condition that the source is the member. A port limit holds for UDP only: the source port of a TCP or TLS connection is whatever the
// sender's system picked.
func sourceCond(m config.TrustedAddress, s source) string {
	var from string
	switch {
	case m.Host != "":
		from = fmt.Sprintf("$sht(dnsby=>%s::%s) != $null", m.Host, s.addr)
	case m.Single() != "":
		from = fmt.Sprintf("%s == \"%s\"", s.addr, m.Single())
	default:
		from = fmt.Sprintf("is_in_subnet(%s, \"%s\")", s.addr, m.Network)
	}
	sip := m.Protocols & config.ProtoSIP
	if s.proto == "" || sip == config.ProtoSIP && len(m.Ports) == 0 {
		return from
	}
	var ports []string
	for _, r := range m.Ports {
		if r.From == r.To {
			ports = append(ports, fmt.Sprintf("%s == %d", s.port, r.From))
		} else {
			ports = append(ports, fmt.Sprintf("(%[1]s >= %[2]d && %[1]s <= %[3]d)", s.port, r.From, r.To))
		}
	}
	var over []string
	if sip&config.ProtoSIPUDP != 0 {
		udp := s.proto + " == \"udp\""
		if len(ports) > 0 {
			udp = "(" + udp + " && (" + strings.Join(ports, " || ") + "))"
		}
		over = append(over, udp)
	}
	if sip&config.ProtoSIPTCP != 0 {
		over = append(over, s.proto+" == \"tcp\"")
	}
	if sip&config.ProtoSIPTLS != 0 {
		over = append(over, s.proto+" == \"tls\"")
	}
	if len(over) == 1 {
		return from + " && " + over[0]
	}
	return from + " && (" + strings.Join(over, " || ") + ")"
}

// orParts is a member's condition as one of several joined by ||.
func orParts(cond string) string {
	if strings.Contains(cond, " && ") {
		return "(" + cond + ")"
	}
	return cond
}

// memberTests are the statements of a source check for the members that no table holds: set the verdict and return. Each is bound to local when it is not empty.
func memberTests(members []config.TrustedAddress, local, verdict string) string {
	var b strings.Builder
	for _, m := range members {
		if m.Plain() {
			continue
		}
		cond := memberCond(m)
		if local != "" {
			cond = fmt.Sprintf("$Ri == \"%s\" && %s", local, cond)
		}
		fmt.Fprintf(&b, "\tif (%s) {\n\t\t%s\n\t\treturn;\n\t}\n", cond, verdict)
	}
	return b.String()
}

// boundNames are the host names of proxy set members that may send SIP, sorted, each once.
func boundNames(c config.Config) []string {
	var out []string
	for _, t := range c.Trunks {
		for _, m := range c.SIPMembers(t) {
			if m.Host != "" {
				out = append(out, m.Host)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
