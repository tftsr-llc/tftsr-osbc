// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"net"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The explicit classification rules are tests at the top of route[SRC_TRUSTED], in the order written: the first whose conditions all hold says
// trusted or not and returns, so the trunks and the allowed list are only asked about a source no rule takes. A refused source is an unknown one:
// its INVITE gets 403 and it counts towards the ban of unknown sources. Every value written into the script is validated (names, canonical
// addresses, a DNS name or IP address).

// classTests are the statements of the explicit rules; verdict is what a rule that takes the request does before it returns.
func classTests(plan config.Plan, verdict func(config.ClassRule) string) string {
	var b strings.Builder
	for _, r := range plan.Classification {
		if r.Rule == "" {
			continue
		}
		var conds []string
		if r.Transport != "" {
			conds = append(conds, fmt.Sprintf("$pr == \"%s\"", r.Transport))
		}
		if r.Local != "" {
			conds = append(conds, fmt.Sprintf("$Ri == \"%s\"", r.Local))
		}
		var sources []string
		for _, n := range r.Networks {
			if a := singleAddress(n); !strings.Contains(a, "/") {
				sources = append(sources, fmt.Sprintf("$si == \"%s\"", a))
			} else {
				sources = append(sources, fmt.Sprintf("is_in_subnet($si, \"%s\")", a))
			}
		}
		if len(sources) > 0 {
			conds = append(conds, "("+strings.Join(sources, " || ")+")")
		}
		fmt.Fprintf(&b, "\t# classification rule %s\n\tif (%s) {\n", r.Rule, strings.Join(conds, " && "))
		if r.TLSPeerName == "" {
			fmt.Fprintf(&b, "\t\t%s\n\t\treturn;\n\t}\n", verdict(r))
			continue
		}
		fmt.Fprintf(&b, "\t\t$var(cn) = \"%s\";\n\t\troute(%s);\n\t\tif ($var(cnameok) == 1) {\n\t\t\t%s\n\t\t\treturn;\n\t\t}\n\t}\n", r.TLSPeerName, peerRoute(r), verdict(r))
	}
	return b.String()
}

// trustVerdict is what a rule does in route[SRC_TRUSTED].
func trustVerdict(r config.ClassRule) string {
	if r.Reject {
		return "$var(trusted) = 0;"
	}
	return "$var(trusted) = 1;"
}

// peerRoute is the route that reads the certificate for the rule's peer name: an address is matched on the IP entries of the certificate.
func peerRoute(r config.ClassRule) string {
	if net.ParseIP(r.TLSPeerName) != nil {
		return "CLASSPEERIP"
	}
	return "CLASSPEER"
}

// classPeerRoutes are the certificate checks the rules use. As for a trunk's certificate (route[TLSNAME]), the DNS names in the certificate are
// the only names when there are any (RFC 6125) and the common name is read only when there is none; an unverified certificate names nobody.
func classPeerRoutes(plan config.Plan) string {
	used := map[string]bool{}
	for _, r := range plan.Classification {
		if r.Rule != "" && r.TLSPeerName != "" {
			used[peerRoute(r)] = true
		}
	}
	var b strings.Builder
	head := "\n# $var(cn) is a name; $var(cnameok) = 1 when the connection's client certificate is verified and names it.\nroute[%s] {\n\t$var(cnameok) = 0;\n\tif ($tls_peer_verified != 1) {\n\t\treturn;\n\t}\n\t$var(ci) = 0;\n"
	if used["CLASSPEER"] {
		fmt.Fprintf(&b, head, "CLASSPEER")
		b.WriteString("\t$var(cany) = 0;\n\twhile ($var(ci) < 64) {\n\t\tif ($(tls_peer_san_hostname[$var(ci)]) == $null) {\n\t\t\tbreak;\n\t\t}\n\t\t$var(cany) = 1;\n\t\t$var(ch) = $(tls_peer_san_hostname[$var(ci)]{s.tolower});\n\t\tif ($var(ch) == $var(cn)) {\n\t\t\t$var(cnameok) = 1;\n\t\t\treturn;\n\t\t}\n\t\t$var(ci) = $var(ci) + 1;\n\t}\n")
		b.WriteString("\tif ($var(cany) == 0) {\n\t\t$var(ch) = $(tls_peer_subject_cn{s.tolower});\n\t\tif ($var(ch) == $var(cn)) {\n\t\t\t$var(cnameok) = 1;\n\t\t}\n\t}\n}\n")
	}
	if used["CLASSPEERIP"] {
		fmt.Fprintf(&b, head, "CLASSPEERIP")
		b.WriteString("\twhile ($var(ci) < 64) {\n\t\tif ($(tls_peer_san_ip[$var(ci)]) == $null) {\n\t\t\tbreak;\n\t\t}\n\t\t$var(ch) = $(tls_peer_san_ip[$var(ci)]);\n\t\tif ($var(ch) == $var(cn)) {\n\t\t\t$var(cnameok) = 1;\n\t\t\treturn;\n\t\t}\n\t\t$var(ci) = $var(ci) + 1;\n\t}\n}\n")
	}
	return b.String()
}
