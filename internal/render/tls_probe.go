// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"net"
	"sort"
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
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// tlsGate is the statement in a TLS trunk's route that refuses the call unless the trunk's certificate has been seen to
// name it. Nothing is sent to the trunk before that.
func tlsGate(t config.Trunk) string {
	if t.Transport != "tls" {
		return ""
	}
	return fmt.Sprintf("\t\tif ($sht(tlsok=>%s) == $null) {\n"+
		"\t\t\troute(LOG_OK_T);\n\t\t\tif ($var(logok) == 1) {\n\t\t\t\txlog(\"L_WARN\", \"trunk %s: no verified certificate naming it yet, call refused\\n\");\n\t\t\t}\n"+
		"\t\t\t$var(sk) = \"tls_gate_refused\";\n\t\t\troute(STAT_INC);\n"+
		"\t\t\tif (isflagset(2)) {\n\t\t\t\t$var(sk) = \"tls_gate_refused_emergency\";\n\t\t\t\troute(STAT_INC);\n\t\t\t}\n"+
		"\t\t\tsl_send_reply(\"503\", \"Service Unavailable\");\n\t\t\texit;\n\t\t}\n", t.Name, t.Name)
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
	// A trunk named by a host name may block the probe process while its name resolves: probe the IP trunks first.
	sort.SliceStable(ts, func(i, j int) bool {
		_, a := certNames(ts[i])
		_, b := certNames(ts[j])
		return a && !b
	})
	var b strings.Builder
	b.WriteString("\n# Pre-flight to every TLS trunk (see the comment in tls_probe.go; run every 2 s by the rtimer module): a trunk whose last probe is older than 10 s\n# gets an OPTIONS over a connection set up like a call's.\nroute[TLSPROBE] {\n")
	for _, t := range ts {
		uri := fmt.Sprintf("sip:%s;transport=tls", hostPort(t))
		fmt.Fprintf(&b, "\tif ($sht(tlsprobed=>%s) == $null && $sht(tlsflight=>%s) == $null) {\n\t\t$sht(tlsflight=>%s) = 1;\n", t.Name, t.Name, t.Name)
		b.WriteString(tlsSelection(t))
		fmt.Fprintf(&b, "\t\t$uac_req(method) = \"OPTIONS\";\n\t\t$uac_req(ruri) = \"%s\";\n\t\t$uac_req(furi) = \"sip:osbc-probe@invalid.invalid\";\n\t\t$uac_req(turi) = \"%s\";\n", uri, uri)
		fmt.Fprintf(&b, "\t\t$uac_req(callid) = \"tlsprobe.\" + $TS;\n\t\t$uac_req(hdrs) = \"Max-Forwards: 1\\r\\n\";\n\t\t$uac_req(evparam) = \"%s\";\n\t\t$uac_req(evroute) = 1;\n\t\tuac_req_send();\n\t\t$xavp(tls) = $null;\n\t}\n", t.Name)
	}
	b.WriteString("}\n")

	b.WriteString("\n# The probe's answer, or the lack of one (408): the entry is set only for a verified certificate that names the trunk.\nevent_route[uac:reply] {\n\t$var(tn) = \"\";\n")
	b.WriteString(failoverReplyHook(c))
	for _, t := range ts {
		fmt.Fprintf(&b, "\tif ($uac_req(evparam) == \"%s\") {\n\t\t$var(tn) = \"%s\";\n\t}\n", t.Name, t.Name)
	}
	b.WriteString("\tif ($var(tn) == \"\") {\n\t\treturn;\n\t}\n\troute(TLSNAME);\n")
	b.WriteString("\t$sht(tlsflight=>$var(tn)) = $null;\n\tif ($var(nameok) == 1) {\n\t\t$sht(tlsok=>$var(tn)) = 1;\n\t\t$sht(tlsprobed=>$var(tn)) = 1;\n\t} else {\n\t\t$sht(tlsok=>$var(tn)) = $null;\n")
	b.WriteString("\t\txlog(\"L_WARN\", \"trunk $var(tn): its certificate is not verified or does not name it, or it did not answer\\n\");\n\t}\n}\n")

	// $var(tn) in, $var(nameok) out. DNS names in the certificate are the only names when there are any (RFC 6125); the
	// subject's common name is read only when the certificate has no DNS name at all. An IP trunk is matched on IP entries.
	b.WriteString("\n# $var(tn) names a TLS trunk; $var(nameok) = 1 when the connection's certificate is verified and names it.\nroute[TLSNAME] {\n\t$var(nameok) = 0;\n\tif ($tls_peer_verified != 1) {\n\t\treturn;\n\t}\n")
	for _, t := range ts {
		names, isIP := certNames(t)
		fmt.Fprintf(&b, "\tif ($var(tn) == \"%s\") {\n\t\t$var(i) = 0;\n\t\t$var(any) = 0;\n\t\twhile ($var(i) < 64) {\n", t.Name)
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
	// An answer to a call sent over TLS that arrives any other way is not from the connection that was checked.
	b.WriteString("\tif ($pr != \"tls\") {\n\t\t$var(tlsbad) = 1;\n\t\t$sht(tlsok=>$dlg_var(trunk_id)) = $null;\n\t\treturn;\n\t}\n")
	b.WriteString("\t$var(tn) = $dlg_var(trunk_id);\n\troute(TLSNAME);\n\tif ($var(nameok) != 1) {\n\t\t$var(tlsbad) = 1;\n\t\t$sht(tlsok=>$var(tn)) = $null;\n")
	b.WriteString("\t\troute(LOG_OK_R);\n\t\tif ($var(logok) == 1) {\n\t\t\txlog(\"L_ERR\", \"reply from $si: the certificate does not name trunk $var(tn), its media is refused\\n\");\n\t\t}\n\t}\n}\n")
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
	return b.String()
}
