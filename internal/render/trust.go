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

// memberCond is the condition that the packet comes from the member. A port limit holds for UDP only: the source port of a TCP or TLS connection is whatever the
// sender's system picked.
func memberCond(m config.TrustedAddress) string {
	var from string
	switch {
	case m.Host != "":
		from = fmt.Sprintf("$sht(dnsby=>%s::$si) != $null", m.Host)
	case m.Single() != "":
		from = fmt.Sprintf("$si == \"%s\"", m.Single())
	default:
		from = fmt.Sprintf("is_in_subnet($si, \"%s\")", m.Network)
	}
	sip := m.Protocols & config.ProtoSIP
	if sip == config.ProtoSIP && len(m.Ports) == 0 {
		return from
	}
	var ports []string
	for _, r := range m.Ports {
		if r.From == r.To {
			ports = append(ports, fmt.Sprintf("$sp == %d", r.From))
		} else {
			ports = append(ports, fmt.Sprintf("($sp >= %d && $sp <= %d)", r.From, r.To))
		}
	}
	var over []string
	if sip&config.ProtoSIPUDP != 0 {
		udp := "$pr == \"udp\""
		if len(ports) > 0 {
			udp = "(" + udp + " && (" + strings.Join(ports, " || ") + "))"
		}
		over = append(over, udp)
	}
	if sip&config.ProtoSIPTCP != 0 {
		over = append(over, "$pr == \"tcp\"")
	}
	if sip&config.ProtoSIPTLS != 0 {
		over = append(over, "$pr == \"tls\"")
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
