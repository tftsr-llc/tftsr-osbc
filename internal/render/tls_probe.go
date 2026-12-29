// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// Kamailio 6.1.5 checks that a TLS trunk's certificate chains to the context's CA file, but not that it names the trunk,
// and the hook that could (event_route[tls:connection-out]) does not run on this path. The name is therefore read by
// the script, from the connection the trunk's own answers arrive on:
//
//   - a timer sends every TLS trunk an OPTIONS over a connection set up exactly like a call's (same profile, same SNI),
//     and the answer's route reads the certificate and records the trunk in the table tlsok when it is verified and names
//     the trunk;
//   - a call is routed to the trunk only while the table lists it (tlsGate), so the INVITE, with the caller's number,
//     location and media addresses, is not sent to a trunk that has not shown a certificate naming it. The listing is not
//     bound to the connection the INVITE leaves on: a connection replaced after the probe is unchecked until the next one,
//     which is why the per-peer CA file rule stays (docs/ROADMAP.md);
//   - the answer to the first INVITE is checked again (route[TLSREPLY]): a connection that was replaced between the
//     probe and the call ends the trunk's entry and refuses the answer's media.

// tlsTrunks returns the TLS trunks in name order.
func tlsTrunks(c config.Config) []config.Trunk {
	var out []config.Trunk
	for _, t := range c.Trunks {
		if t.Transport == "tls" {
			out = append(out, c.WithDestinations(t))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ocspChecked says whether a TLS trunk's certificate is looked up in the table of the refused certificates: its context names a responder and pins certificates.
func ocspChecked(c config.Config, t config.Trunk) bool {
	return t.Transport == "tls" && tlsContext(c, t.TLSContext).OCSPURL != ""
}

// ocspOn says whether any TLS trunk is checked by OCSP.
func ocspOn(c config.Config) bool {
	return slices.ContainsFunc(tlsTrunks(c), func(t config.Trunk) bool { return ocspChecked(c, t) })
}

// tlsGate is the statement in a TLS trunk's route that refuses the call unless the trunk's certificate has been seen to
// name it. Nothing is sent to the trunk before that.
func tlsGate(c config.Config, t config.Trunk) string {
	if t.Transport != "tls" || len(t.Alternates) > 0 {
		return "" // a trunk with alternates is checked per address, once the dispatcher has chosen one (tlsAddrGate)
	}
	old, and := "", ""
	if HostKey(t.Host) != "" {
		// $var(dnsk) is empty when the call goes to the address before, which has shown the certificate
		old = fmt.Sprintf("\t\tif ($sht(tlsok=>%s) == $null) {\n\t\t\troute(DNS_TLS);\n\t\t}\n", t.Name)
		and = " && $var(dnsk) != \"\""
	}
	return old + fmt.Sprintf("\t\tif ($sht(tlsok=>%s) == $null"+and+") {\n"+overflowSnippet(c, t, "\t\t\t")+
		"\t\t\troute(LOG_OK_T);\n\t\t\tif ($var(logok) == 1) {\n\t\t\t\txlog(\"L_WARN\", \"trunk %s: no verified certificate naming it yet, call refused\\n\");\n\t\t\t}\n"+
		"\t\t\t$var(sk) = \"tls_gate_refused\";\n\t\t\troute(STAT_INC);\n"+
		"\t\t\tif (isflagset(2)) {\n\t\t\t\t$var(sk) = \"tls_gate_refused_emergency\";\n\t\t\t\troute(STAT_INC);\n\t\t\t}\n"+
		"\t\t\tsl_send_reply(\"503\", \"Service Unavailable\");\n\t\t\texit;\n\t\t}\n", t.Name, t.Name)
}

// tlsAltTrunks returns the TLS trunks with alternate addresses in name order: each of their addresses has its own entry in tlsok, named
// "<trunk>|<host>:<port>" (the address as the dispatcher list writes it), set by that address's own probe.
func tlsAltTrunks(c config.Config) []config.Trunk {
	var out []config.Trunk
	for _, t := range tlsTrunks(c) {
		if len(t.Alternates) > 0 {
			out = append(out, t)
		}
	}
	return out
}

// addresses returns the host:port of the trunk's own address and of each alternate, in the order of the dispatcher list.
func addresses(t config.Trunk) []string {
	out := []string{hostPort(t)}
	for _, a := range t.Alternates {
		out = append(out, net.JoinHostPort(config.CanonicalHost(a.Host), strconv.Itoa(a.Port)))
	}
	return out
}

// tlsAltLoop is the statements that walk the dispatcher's addresses from the one chosen until one has shown a certificate naming the
// trunk (an entry in tlsok), taking each one that has not out of service (the dispatcher and the probe's record can disagree for a
// while: an entry expires 30 s after the last good probe, the state only changes when a probe answer or its timeout arrives). $var(tlsgo)
// is 1 when an address was found and $var(tlskey) is its entry; at most 8 are looked at.
func tlsAltLoop(name string, set int, indent string) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, indent+format+"\n", args...) }
	w("$var(tlsn) = 0;")
	w("$var(tlsgo) = 0;")
	w("while ($var(tlsn) < 8) {")
	w("\t$var(tlskey) = \"%s|\" + $dd + \":\" + $dp;", name)
	w("\tif ($sht(tlsok=>$var(tlskey)) != $null) {")
	w("\t\t$var(tlsgo) = 1;")
	w("\t\tbreak;")
	w("\t}")
	w("\t$var(dsg) = \"%d\";", set)
	w("\t$var(dsu) = \"sip:\" + $dd + \":\" + $dp + \";transport=tls\";")
	w("\t$var(dsst) = \"i\";")
	w("\troute(DSSET);")
	w("\tif (!ds_next_dst()) {")
	w("\t\tbreak;")
	w("\t}")
	w("\t$var(tlsn) = $var(tlsn) + 1;")
	w("}")
	return b.String()
}

// tlsAddrGate is the statements, in the route of a TLS trunk with alternates and after the dispatcher chose the address, that send the
// call only to an address that has shown a certificate naming the trunk: one that has not is taken out of service and the next is
// looked at; with none left the call is refused. The address is the one the Request-URI then names.
func tlsAddrGate(c config.Config, t config.Trunk, set int) string {
	if t.Transport != "tls" || len(t.Alternates) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(tlsAltLoop(t.Name, set, "\t\t"))
	fmt.Fprintf(&b, "\t\tif ($var(tlsgo) != 1) {\n"+overflowSnippet(c, t, "\t\t\t")+
		"\t\t\troute(LOG_OK_T);\n\t\t\tif ($var(logok) == 1) {\n\t\t\t\txlog(\"L_WARN\", \"trunk %s: no address has a verified certificate naming the trunk, call refused\\n\");\n\t\t\t}\n"+
		"\t\t\t$var(sk) = \"tls_gate_refused\";\n\t\t\troute(STAT_INC);\n"+
		"\t\t\tif (isflagset(2)) {\n\t\t\t\t$var(sk) = \"tls_gate_refused_emergency\";\n\t\t\t\troute(STAT_INC);\n\t\t\t}\n"+
		"\t\t\tsl_send_reply(\"503\", \"Service Unavailable\");\n\t\t\texit;\n\t\t}\n\t\troute(ALT_RURI);\n", t.Name)
	return b.String()
}

// certNames returns what a certificate may carry to name the trunk: its host name and, for a name of several labels, the
// wildcard that replaces the first label (a carrier's certificate often has one). An IP trunk has only its address.
func certNames(t config.Trunk) (names []string, isIP bool) {
	if n := t.TLSName(); n != "" {
		names = []string{n}
		if _, rest, ok := strings.Cut(n, "."); ok && strings.Contains(rest, ".") {
			names = append(names, "*."+rest)
		}
		return names, false
	}
	// With no name to match, the address: the one written as tls_server_name when there is one (the certificate names that
	// address even if the trunk is reached through a host name), else the host's.
	if ip := net.ParseIP(t.TLSServerName); ip != nil {
		return []string{ip.String()}, true
	}
	return []string{config.CanonicalHost(t.Host)}, true
}

// anyOf renders a comparison of $var(h) with each name.
func anyOf(names []string) string {
	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = fmt.Sprintf("$var(h) == \"%s\"", n)
	}
	return strings.Join(parts, " || ")
}

// tlsProbeRoutes renders the timer, the answer's route and the name check. Every value written is a validated trunk name,
// host or server name, or a fixed word.
func tlsProbeRoutes(c config.Config) string {
	ts := tlsTrunks(c)
	if len(ts) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n# Pre-flight to every TLS trunk (see the comment in tls_probe.go; run every 2 s by the rtimer module): a trunk whose last probe is older than 10 s\n# gets an OPTIONS over a connection set up like a call's.\nroute[TLSPROBE] {\n")
	for _, t := range ts {
		if len(t.Alternates) > 0 {
			continue // probed address by address below
		}
		uri := fmt.Sprintf("sip:%s;transport=tls", hostPort(t))
		known, dest, done := "", "", ""
		if n := HostKey(t.Host); n != "" { // to the address a call would go to; while none is known there is nobody to ask
			known = fmt.Sprintf(" && $sht(dnsname=>%s) =~ \"[.:]\"", n)
			dest = fmt.Sprintf("\t\t$var(dnsa) = $sht(dnsname=>%s);\n\t\t$uac_req(ouri) = %s;\n", n, trunkURI(t))
			done = "\t\t$uac_req(ouri) = $null;\n"
		}
		fmt.Fprintf(&b, "\tif ($sht(tlsprobed=>%s) == $null && $sht(tlsflight=>%s) == $null%s) {\n\t\t$sht(tlsflight=>%s) = 1;\n", t.Name, t.Name, known, t.Name)
		b.WriteString(tlsSelection(t))
		b.WriteString(probeSocket(c, t, "\t\t"))
		fmt.Fprintf(&b, "\t\t$uac_req(method) = \"OPTIONS\";\n\t\t$uac_req(ruri) = \"%s\";\n\t\t$uac_req(furi) = \"sip:osbc-probe@invalid.invalid\";\n\t\t$uac_req(turi) = \"%s\";\n%s", uri, uri, dest)
		fmt.Fprintf(&b, "\t\t$uac_req(callid) = \"tlsprobe.\" + $TS;\n\t\t$uac_req(hdrs) = \"Max-Forwards: 1\\r\\n\";\n\t\t$uac_req(evparam) = \"%s\";\n\t\t$uac_req(evroute) = 1;\n\t\tuac_req_send();\n", t.Name)
		if n := HostKey(t.Host); n != "" {
			// the address before the name moved, in the same way: calls go there when the one above does not answer, if it has the certificate too
			fmt.Fprintf(&b, "\t\t$var(dnsa) = $sht(dnsold=>%s);\n\t\tif ($var(dnsa) =~ \"[.:]\") {\n\t\t\t$uac_req(ouri) = %s;\n\t\t\t$uac_req(callid) = \"tlsprobe.o.\" + $TS;\n"+
				"\t\t\t$uac_req(evparam) = \"tlso|%s|\" + $var(dnsa);\n\t\t\tuac_req_send();\n\t\t}\n", n, trunkURI(t), t.Name)
		}
		fmt.Fprintf(&b, "%s\t\t$xavp(tls) = $null;\n\t}\n", done)
	}
	for _, t := range tlsAltTrunks(c) {
		set := failoverSet(c, t.Name)
		for _, hp := range addresses(t) {
			uri := fmt.Sprintf("sip:%s;transport=tls", hp)
			key := t.Name + "|" + hp
			fmt.Fprintf(&b, "\t$var(tk) = \"%s\";\n\tif ($sht(tlsprobed=>$var(tk)) == $null && $sht(tlsflight=>$var(tk)) == $null) {\n\t\t$sht(tlsflight=>$var(tk)) = 1;\n", key)
			b.WriteString(tlsSelection(t))
			b.WriteString(probeSocket(c, t, "\t\t"))
			fmt.Fprintf(&b, "\t\t$uac_req(method) = \"OPTIONS\";\n\t\t$uac_req(ruri) = \"%s\";\n\t\t$uac_req(furi) = \"sip:osbc-probe@invalid.invalid\";\n\t\t$uac_req(turi) = \"%s\";\n", uri, uri)
			fmt.Fprintf(&b, "\t\t$uac_req(callid) = \"tlsprobe.\" + $TS;\n\t\t$uac_req(hdrs) = \"Max-Forwards: 1\\r\\n\";\n\t\t$uac_req(evparam) = \"tlsa|%s|%d|%s\";\n\t\t$uac_req(evroute) = 1;\n\t\tuac_req_send();\n\t\t$xavp(tls) = $null;\n\t}\n", t.Name, set, hp)
		}
	}
	b.WriteString("}\n")

	// A probe nobody answered ends 30 s after it was sent (the transaction's own timer), also when it could not be sent at all. The entry in tlsok lives for 30 s, so
	// one that is there now is from a later probe that was answered: the end of the old one must not remove it, or a trunk that is back loses calls for 30 s.
	old := func(key, indent string) string {
		return indent + "if ($uac_req(evtype) == 2 && $sht(tlsok=>" + key + ") != $null) {\n" + indent + "\treturn;\n" + indent + "}\n"
	}
	b.WriteString("\n# The probe's answer, or the lack of one (evtype 2): the entry is set only for a verified certificate that names the trunk.\nevent_route[uac:reply] {\n\t$var(tn) = \"\";\n")
	b.WriteString(failoverReplyHook(c))
	if namedTLS(c) {
		b.WriteString("\tif ($(uac_req(evparam){s.substr,0,5}) == \"tlso|\") {\n\t\t$var(tn) = $(uac_req(evparam){s.select,1,|});\n\t\t$var(tk) = $var(tn) + \"|\" + $(uac_req(evparam){s.select,2,|});\n" + old("$var(tk)", "\t\t") +
			"\t\troute(TLSNAME);\n\t\tif ($var(nameok) == 1) {\n\t\t\t$sht(tlsok=>$var(tk)) = 1;\n\t\t} else {\n\t\t\t$sht(tlsok=>$var(tk)) = $null;\n\t\t}\n\t\treturn;\n\t}\n")
	}
	if len(tlsAltTrunks(c)) > 0 {
		// An address of a trunk with alternates: "tlsa|<trunk>|<set>|<host:port>". The certificate it showed sets its entry in tlsok and
		// its state in the dispatcher together, so a call is only sent where the certificate was seen to name the trunk.
		b.WriteString("\tif ($(uac_req(evparam){s.substr,0,5}) == \"tlsa|\") {\n\t\t$var(tn) = $(uac_req(evparam){s.select,1,|});\n\t\t$var(dsg) = $(uac_req(evparam){s.select,2,|});\n\t\t$var(dsh) = $(uac_req(evparam){s.select,3,|});\n")
		b.WriteString("\t\t$var(tk) = $var(tn) + \"|\" + $var(dsh);\n\t\t$var(dsu) = \"sip:\" + $var(dsh) + \";transport=tls\";\n" + old("$var(tk)", "\t\t") + "\t\troute(TLSNAME);\n\t\t$sht(tlsflight=>$var(tk)) = $null;\n")
		b.WriteString("\t\tif ($var(nameok) == 1) {\n\t\t\t$sht(tlsok=>$var(tk)) = 1;\n\t\t\t$sht(tlsprobed=>$var(tk)) = 1;\n\t\t\t$var(dsst) = \"a\";\n\t\t} else {\n\t\t\t$sht(tlsok=>$var(tk)) = $null;\n\t\t\t$var(dsst) = \"i\";\n")
		b.WriteString("\t\t\txlog(\"L_WARN\", \"trunk $var(tn): its certificate is not verified or does not name it, or it did not answer, at $var(dsh)\\n\");\n\t\t}\n\t\troute(DSSET);\n\t\treturn;\n\t}\n")
	}
	for _, t := range ts {
		if len(t.Alternates) > 0 {
			continue
		}
		fmt.Fprintf(&b, "\tif ($uac_req(evparam) == \"%s\") {\n\t\t$var(tn) = \"%s\";\n\t}\n", t.Name, t.Name)
	}
	b.WriteString("\tif ($var(tn) == \"\") {\n\t\treturn;\n\t}\n" + old("$var(tn)", "\t") + "\troute(TLSNAME);\n")
	b.WriteString("\t$sht(tlsflight=>$var(tn)) = $null;\n\tif ($var(nameok) == 1) {\n\t\t$sht(tlsok=>$var(tn)) = 1;\n\t\t$sht(tlsprobed=>$var(tn)) = 1;\n\t} else {\n\t\t$sht(tlsok=>$var(tn)) = $null;\n")
	b.WriteString("\t\txlog(\"L_WARN\", \"trunk $var(tn): its certificate is not verified or does not name it, or it did not answer\\n\");\n\t}\n}\n")

	// $var(tn) in, $var(nameok) out. DNS names in the certificate are the only names when there are any (RFC 6125); the
	// subject's common name is read only when the certificate has no DNS name at all. An IP trunk is matched on IP entries.
	b.WriteString("\n# $var(tn) names a TLS trunk; $var(nameok) = 1 when the connection's certificate is verified and names it.\nroute[TLSNAME] {\n\t$var(nameok) = 0;\n\tif ($tls_peer_verified != 1) {\n\t\treturn;\n\t}\n")
	for _, t := range ts {
		names, isIP := certNames(t)
		fmt.Fprintf(&b, "\tif ($var(tn) == \"%s\") {\n", t.Name)
		if ocspChecked(c, t) {
			// a certificate the revocation answers refuse (revoked, or an answer that has ended) names nobody
			fmt.Fprintf(&b, "\t\t$var(ocspk) = \"%s|\" + $tls_peer_serial;\n\t\tif ($sht(ocspbad=>$var(ocspk)) != $null) {\n\t\t\treturn;\n\t\t}\n", t.TLSContext)
		}
		b.WriteString("\t\t$var(i) = 0;\n\t\t$var(any) = 0;\n\t\twhile ($var(i) < 64) {\n")
		if isIP {
			fmt.Fprintf(&b, "\t\t\tif ($(tls_peer_san_ip[$var(i)]) == $null) {\n\t\t\t\tbreak;\n\t\t\t}\n\t\t\t$var(h) = $(tls_peer_san_ip[$var(i)]);\n")
			fmt.Fprintf(&b, "\t\t\tif (%s) {\n\t\t\t\t$var(nameok) = 1;\n\t\t\t\treturn;\n\t\t\t}\n\t\t\t$var(i) = $var(i) + 1;\n\t\t}\n\t\treturn;\n\t}\n", anyOf(names))
			continue
		}
		fmt.Fprintf(&b, "\t\t\tif ($(tls_peer_san_hostname[$var(i)]) == $null) {\n\t\t\t\tbreak;\n\t\t\t}\n\t\t\t$var(any) = 1;\n\t\t\t$var(h) = $(tls_peer_san_hostname[$var(i)]{s.tolower});\n")
		fmt.Fprintf(&b, "\t\t\tif (%s) {\n\t\t\t\t$var(nameok) = 1;\n\t\t\t\treturn;\n\t\t\t}\n\t\t\t$var(i) = $var(i) + 1;\n\t\t}\n", anyOf(names))
		fmt.Fprintf(&b, "\t\tif ($var(any) == 0) {\n\t\t\t$var(h) = $(tls_peer_subject_cn{s.tolower});\n\t\t\tif ($var(h) == \"%s\") {\n\t\t\t\t$var(nameok) = 1;\n\t\t\t}\n\t\t}\n\t\treturn;\n\t}\n", names[0])
	}
	b.WriteString("}\n")

	b.WriteString("\n# The answer to a call's first INVITE, from a TLS trunk: its connection's certificate must still name the trunk. If not, the\n# trunk's entry ends (no more calls until a probe passes) and the answer's media is refused (route[MEDIA_REPLY]).\nroute[TLSREPLY] {\n\t$var(tlsbad) = 0;\n")
	b.WriteString("\tif (!is_method(\"INVITE\") || $cs != $dlg_var(init_cseq) || $ft != $dlg(from_tag)) {\n\t\treturn;\n\t}\n")
	conds := make([]string, len(ts))
	for i, t := range ts {
		conds[i] = fmt.Sprintf("$dlg_var(trunk_id) == \"%s\"", t.Name)
	}
	fmt.Fprintf(&b, "\tif (!(%s)) {\n\t\treturn;\n\t}\n", strings.Join(conds, " || "))
	// The entry the call went through: the trunk's, or for a trunk with alternates the address's (kept in the dialog when the call was sent).
	b.WriteString("\t$var(tn) = \"\" + $dlg_var(trunk_id);\n\t$var(tk) = $var(tn);\n")
	if namedTLS(c) {
		// a call that went on to the address before its trunk's name moved: the entry of the one the answer comes from
		b.WriteString("\tif ($dlg_var(dnsat) != $null && ($dlg_var(dnsat) == $si || $dlg_var(dnsat) == \"[\" + $si + \"]\")) {\n\t\t$var(tk) = $var(tn) + \"|\" + $dlg_var(dnsat);\n\t}\n")
	}
	alts := tlsAltTrunks(c)
	for _, t := range alts {
		// the entry of the address the answer came from (a late answer of an address the call has left must not end the one it went on to)
		fmt.Fprintf(&b, "\tif ($var(tn) == \"%s\") {\n\t\tif ($si =~ \":\") {\n\t\t\t$var(tk) = \"%s|[\" + $si + \"]:\" + $sp;\n\t\t} else {\n\t\t\t$var(tk) = \"%s|\" + $si + \":\" + $sp;\n\t\t}\n\t}\n", t.Name, t.Name, t.Name)
		b.WriteString(tlsNameKeys(t))
	}
	// An answer to a call sent over TLS that arrives any other way is not from the connection that was checked.
	b.WriteString("\tif ($pr != \"tls\") {\n\t\t$var(tlsbad) = 1;\n\t\t$sht(tlsok=>$var(tk)) = $null;\n")
	if len(alts) > 0 {
		b.WriteString("\t\troute(TLSALTDOWN);\n")
	}
	b.WriteString("\t\treturn;\n\t}\n")
	b.WriteString("\troute(TLSNAME);\n\tif ($var(nameok) != 1) {\n\t\t$var(tlsbad) = 1;\n\t\t$sht(tlsok=>$var(tk)) = $null;\n")
	if len(alts) > 0 {
		b.WriteString("\t\troute(TLSALTDOWN);\n")
	}
	b.WriteString("\t\troute(LOG_OK_R);\n\t\tif ($var(logok) == 1) {\n\t\t\txlog(\"L_ERR\", \"reply from $si: the certificate does not name trunk $var(tn), its media is refused\\n\");\n\t\t}\n\t}\n}\n")
	if len(alts) > 0 {
		// The address a call went to showed another certificate on the answer: it leaves service until a probe passes again.
		b.WriteString("\n# $var(tn) is the trunk and $var(tk) the entry (\"<trunk>|<host>:<port>\") of the address a call went to: take the address out of service.\nroute[TLSALTDOWN] {\n")
		for _, t := range alts {
			fmt.Fprintf(&b, "\tif ($var(tn) == \"%s\") {\n\t\t$var(dsg) = \"%d\";\n\t\t$var(dsu) = \"sip:\" + $(var(tk){s.select,1,|}) + \";transport=tls\";\n\t\t$var(dsst) = \"i\";\n\t\troute(DSSET);\n\t}\n", t.Name, failoverSet(c, t.Name))
		}
		b.WriteString("}\n")
		// In the failure route, after the dispatcher chose the next address.
		b.WriteString("\n# After ds_next_dst in the failure route: the next address must have shown a certificate naming the trunk too; one that has not is taken\n# out of service and the one after it is looked at ($var(tlsfail) = 1: none is left, so the call is not sent anywhere).\nroute[TLSALTNEXT] {\n\t$var(tlsfail) = 0;\n")
		for _, t := range alts {
			fmt.Fprintf(&b, "\tif ($dlg_var(trunk_id) == \"%s\") {\n%s\t\tif ($var(tlsgo) != 1) {\n\t\t\t$var(tlsfail) = 1;\n\t\t}\n\t}\n", t.Name, tlsAltLoop(t.Name, failoverSet(c, t.Name), "\t\t"))
		}
		b.WriteString("}\n")
	}
	return b.String()
}

// tlsDialogRoute renders route[TLSCTX]: the client profile and server name for a request inside a call, chosen by the call's
// trunk the way a new call's is (tlsSelection). Without it a request that cannot reuse the call's open connection (a BYE
// after the connection was closed, or one sent by the dialog module) would be sent over a connection set up with the default
// profile, which does not trust the trunk's CA.
func tlsDialogRoute(c config.Config) string {
	ts := tlsTrunks(c)
	if len(ts) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n# The TLS client profile of the call's trunk, for a request inside the call.\nroute[TLSCTX] {\n")
	for _, t := range ts {
		fmt.Fprintf(&b, "\tif ($dlg_var(trunk_id) == \"%s\") {\n%s\t\treturn;\n\t}\n", t.Name, tlsSelection(t))
	}
	b.WriteString("}\n")
	b.WriteString("\n# The TLS client profile of a trunk that made the call, for a request that goes back to it when its own connection is gone (it closed it, or this service was\n# restarted). A caller over TLS that is no such trunk cannot be called back: the default profile trusts nobody.\nroute[TLSCALLER] {\n")
	for _, t := range ts {
		for _, a := range tlsCallerAddrs(t) {
			fmt.Fprintf(&b, "\tif ($dlg_var(caller_ip) == \"%s\") {\n%s\t\treturn;\n\t}\n", a, tlsSelection(t))
		}
	}
	b.WriteString("\treturn;\n}\n") // never an empty route, which Kamailio does not parse
	return b.String()
}

// tlsCallerAddrs is the addresses a TLS trunk's calls come from, as the script sees them: those the configuration gives as single addresses.
func tlsCallerAddrs(t config.Trunk) []string {
	var out []string
	for _, s := range t.StaticAddresses() {
		if a, err := netip.ParseAddr(s); err == nil && !slices.Contains(out, a.String()) {
			out = append(out, a.String())
		}
	}
	return out
}
