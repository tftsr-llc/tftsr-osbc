// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// Transfer by REFER, pass mode (docs/design/refer.md). Kamailio stays a proxy: a REFER and its NOTIFY progress are relayed inside the dialog when the side that
// asks is a trunk with refer "pass". The Refer-To is written anew at the SBC's own address, so that the transfer call is a new call under every rule. Nothing
// here ends a call: every refusal answers the one request, before the dialog module sees it.

const (
	// maxRefers is how many REFERs of one call are passed on.
	maxRefers = 10
	// maxReferMessage and maxSipfrag bound what is read of a REFER and of a NOTIFY body.
	maxReferMessage = 8192
	maxSipfrag      = 4096
)

func referOn(c config.Config) bool {
	for _, t := range c.Trunks {
		if t.ReferPolicy() == config.ReferPass {
			return true
		}
	}
	return false
}

// referMay is route[REFER_MAY]: $var(rok) = 1 when the side that asks for the transfer ($var(rask): 1 the caller, 0 the callee) has refer "pass". The callee is
// the dialog's trunk. The caller is known by its address: every trunk that has it as a source has to pass, so that an address shared with a refusing trunk may not.
func referMay(c config.Config) string {
	var b strings.Builder
	b.WriteString("route[REFER_MAY] {\n\t$var(rok) = 0;\n\t$var(rno) = 0;\n\tif ($var(rask) == 1) {\n")
	trunks := sortedTrunks(c)
	sort.Slice(trunks, func(i, j int) bool { return trunks[i].Name < trunks[j].Name })
	multi := len(c.Listen.All()) > 1
	for _, t := range trunks {
		mark := "rno"
		if t.ReferPolicy() == config.ReferPass {
			mark = "rok"
		}
		link := ""
		if multi {
			link = fmt.Sprintf(" && $dlg_var(cri) == \"%s\"", t.Local(c.Listen))
		}
		for _, ip := range sourcesOf(t) {
			fmt.Fprintf(&b, "\t\tif ($dlg_var(caller_ip) == \"%s\"%s) {\n\t\t\t$var(%s) = 1;\n\t\t}\n", ip, link, mark)
		}
	}
	b.WriteString("\t\tif ($var(rno) == 1) {\n\t\t\t$var(rok) = 0;\n\t\t}\n\t\treturn;\n\t}\n")
	for _, t := range trunks {
		if t.ReferPolicy() == config.ReferPass {
			fmt.Fprintf(&b, "\tif ($dlg_var(trunk_id) =~ \"^%s$\") {\n\t\t$var(rok) = 1;\n\t}\n", regexp.QuoteMeta(t.Name))
		}
	}
	b.WriteString("}\n")
	return b.String()
}

// referRoutes is the routes of a configuration where a trunk passes transfers on. emergency is the numbers no transfer may name.
func referRoutes(c config.Config, emergency []string) string {
	quoted := make([]string, len(emergency))
	for i, n := range emergency {
		quoted[i] = regexp.QuoteMeta(n)
	}
	return referMay(c) + referGate(strings.Join(quoted, "|")) + referRewrite(c) + `
# route[REFER_NO]: the request is refused with $var(rcode) and $var(rwhy). Only the request: the call goes on.
route[REFER_NO] {
	$var(sk) = "refer_refused";
	route(STAT_INC);
	route(LOG_OK);
	if ($var(logok) == 1) {
		xlog("L_WARN", "call $ci: $rm from $si refused: $var(rwhy)\n");
	}
	sl_send_reply("$var(rcode)", "$var(rreason)");
	exit;
}
`
}

func referGate(emergency string) string {
	return fmt.Sprintf(`
# route[REFER_GATE]: a REFER or NOTIFY of a known dialog whose sender is who it says ($var(peer) is set). $var(rc) = 1 when the caller sent it.
route[REFER_GATE] {
	# a retransmission is absorbed by the transaction
	t_check_trans();
	$var(rc) = 0;
	if ($ft == $dlg(from_tag)) {
		$var(rc) = 1;
	}
	$var(rcode) = 403;
	$var(rreason) = "Forbidden";
	# a transfer is asked for by the sender of a REFER, and progress by the side that was asked
	$var(rask) = $var(rc);
	if (is_method("NOTIFY")) {
		$var(rask) = 1 - $var(rc);
	}
	route(REFER_MAY);
	if ($var(rok) != 1) {
		$var(rcode) = 405;
		$var(rreason) = "Method Not Allowed";
		$var(rwhy) = "the trunk does not pass transfers";
		route(REFER_NO);
	}
	# an emergency call is not transferred: the new call would not carry the caller's location, and the first leg is often ended before it is up
	if ($dlg_var(urgent) == "1" || $dlg_var(emergency) == "1" || $dlg_var(g911) == "1" || $dlg_var(lostc) == "1") {
		$var(rwhy) = "an emergency call is not transferred";
		route(REFER_NO);
	}
	if (is_method("NOTIFY")) {
		$var(rev) = "";
		if ($hdr(Event) != $null) {
			$var(rev) = $hdr(Event);
		} else if ($hdr(o) != $null) {
			$var(rev) = $hdr(o);
		}
		if ($(var(rev){s.encode.hexa}) =~ "^(..)*00" || $var(rev) =~ "[\r\n]" || !($var(rev) =~ "^[ \t]*refer([ \t]*;[ \t]*id[ \t]*=[ \t]*[0-9]+)?[ \t]*$")) {
			$var(rcode) = 489;
			$var(rreason) = "Bad Event";
			$var(rwhy) = "not a transfer's progress";
			route(REFER_NO);
		}
		if ($rb != $null && $(rb{s.len}) > 0) {
			if ($(rb{s.len}) > %[1]d || $hdr(Content-Encoding) != $null || $cT == $null || !($cT =~ "^[ \t]*message/sipfrag([ \t]*;|[ \t]*$)") || $(rb{s.substr,0,8}) != "SIP/2.0 " || !($(rb{s.substr,8,3}) =~ "^[1-6][0-9][0-9]$")) {
				$var(rcode) = 400;
				$var(rreason) = "Bad Request";
				$var(rwhy) = "not a sipfrag status";
				route(REFER_NO);
			}
		}
		return;
	}
	if (($rb != $null && $(rb{s.len}) > 0) || $ml > %[2]d) {
		$var(rwhy) = "a body, or a message that is too long";
		route(REFER_NO);
	}
	# matching stops at a NUL byte and a header is written out by its length: one anywhere is refused before anything is matched
	if ($(mb{s.encode.hexa}) =~ "^(..)*00") {
		$var(rwhy) = "a NUL byte";
		route(REFER_NO);
	}
	# one Refer-To, in either form (the message has no body, so these are header lines)
	if ($mb =~ "\n(refer-to|r)[ \t]*:(.|\n)*\n(refer-to|r)[ \t]*:") {
		$var(rwhy) = "more than one Refer-To";
		route(REFER_NO);
	}
	$var(rv) = "";
	if ($hdr(Refer-To) != $null) {
		$var(rv) = $hdr(Refer-To);
	} else if ($hdr(r) != $null) {
		$var(rv) = $hdr(r);
	}
	# only an address with a number: no headers behind "?" (Replaces included), no escapes, no other method, one value
	if ($(var(rv){s.encode.hexa}) =~ "^(..)*00" || $var(rv) =~ "[\r\n%%?]" || $var(rv) =~ ";[ \t]*method[ \t]*=" || !($var(rv) =~ "^([^<>,]*<(sips?:[+]?[0-9]+@[^<>, ]+|tel:[+]?[0-9]+(;[^<>, ]*)?)>|[ \t]*(sips?:[+]?[0-9]+@[^<>,; ]+|tel:[+]?[0-9]+))[ \t]*$")) {
		$var(rwhy) = "Refer-To is not a plain address of a number";
		route(REFER_NO);
	}
	$var(rnum) = $(var(rv){re.subst,/^([^<]*<|[ 	]*)(sips?|tel):([+]?[0-9]+)([@;> 	].*)?$/\3/i});
	if (!($var(rnum) =~ "^[+]?[0-9]+$") || $(var(rnum){s.len}) > 33) {
		$var(rwhy) = "Refer-To is not a plain address of a number";
		route(REFER_NO);
	}
	if ($var(rnum) =~ "^[+]?(%[3]s)$") {
		$var(rwhy) = "an emergency number is dialled, not transferred to";
		route(REFER_NO);
	}
	$var(rbv) = "";
	if ($hdr(Referred-By) != $null) {
		$var(rbv) = $hdr(Referred-By);
	} else if ($hdr(b) != $null) {
		$var(rbv) = $hdr(b);
	}
	if ($(var(rbv){s.encode.hexa}) =~ "^(..)*00") {
		$var(rwhy) = "a NUL byte in Referred-By";
		route(REFER_NO);
	}
	$var(refn) = 0;
	if ($dlg_var(refn) != $null) {
		$var(refn) = $(dlg_var(refn){s.int});
	}
	if ($var(refn) >= %[4]d) {
		$var(rwhy) = "too many transfers of one call";
		route(REFER_NO);
	}
}
`, maxSipfrag, maxReferMessage, emergency, maxRefers)
}

func referRewrite(c config.Config) string {
	var b strings.Builder
	primary := uriHost(c.Listen.All()[0])
	if c.TopologyHiding != nil {
		primary = uriHost(c.TopologyHiding.Address(c.Listen))
	}
	b.WriteString(`
# route[REFER_REWRITE]: after the next hop is set. The Refer-To and Referred-By are written anew at the address of this SBC that the receiving side knows; the
# progress of a NOTIFY is cut to its status, as the rest of a sipfrag can name the network behind.
route[REFER_REWRITE] {
	if (is_method("NOTIFY")) {
		$var(rev) = "";
		if ($hdr(Event) != $null) {
			$var(rev) = $hdr(Event);
		} else if ($hdr(o) != $null) {
			$var(rev) = $hdr(o);
		}
		remove_hf_re("^(event|o)$");
		append_hf("Event: $var(rev)\r\n");
		if ($rb != $null && $(rb{s.len}) > 0) {
			$var(rfrag) = "SIP/2.0 " + $(rb{s.substr,8,3}) + " Transfer\r\n";
			set_body("$var(rfrag)", "message/sipfrag;version=2.0");
		}
		msg_apply_changes();
		return;
	}
`)
	fmt.Fprintf(&b, "\t$var(rhost) = \"%s\";\n", primary)
	if c.TopologyHiding == nil && len(c.Listen.All()) > 1 {
		// the caller's REFER goes to the trunk, the callee's to the caller: each is given the address of the link it is on
		b.WriteString(`	if ($var(rc) == 1) {
		if ($dlg_var(tloc) != $null) {
			$var(rhost) = "" + $dlg_var(tloc);
		}
	} else if ($dlg_var(cri) != $null) {
		$var(rhost) = "" + $dlg_var(cri);
	}
	if ($var(rhost) =~ ":" && !($var(rhost) =~ "^[[]")) {
		$var(rhost) = "[" + $var(rhost) + "]";
	}
`)
	}
	udp := c.Listen.UDPPort
	fmt.Fprintf(&b, "\t$var(rport) = %d;\n\t$var(rtp) = \"\";\n", udp)
	for _, t := range []struct {
		name string
		port int
	}{{"tcp", c.Listen.TCPPort}, {"tls", c.Listen.TLSPort}} {
		if t.port != 0 {
			fmt.Fprintf(&b, "\tif ($dP == \"%[1]s\") {\n\t\t$var(rport) = %[2]d;\n\t\t$var(rtp) = \";transport=%[1]s\";\n\t}\n", t.name, t.port)
		}
	}
	b.WriteString(`	# counted here, where the dialog is this request's own (dlg_manage)
	$var(refn) = $var(refn) + 1;
	$dlg_var(refn) = $var(refn);
	$var(rby) = "";
	$var(rv) = "";
	if ($hdr(Referred-By) != $null) {
		$var(rv) = $hdr(Referred-By);
	} else if ($hdr(b) != $null) {
		$var(rv) = $hdr(b);
	}
	if (!($var(rv) =~ "[\r\n]") && $var(rv) =~ "^[^<>]*<sips?:[+A-Za-z0-9._-]+@[^<>]*>") {
		$var(rby) = $(var(rv){re.subst,/^[^<]*<sips?:([+A-Za-z0-9._-]+)@.*$/\1/i});
	}
	if (!($var(rby) =~ "^[+A-Za-z0-9._-]+$")) {
		$var(rby) = "";
	}
	remove_hf_re("^(refer-to|r|referred-by|b)$");
	append_hf("Refer-To: <sip:$var(rnum)@$var(rhost):$var(rport)$var(rtp)>\r\n");
	if ($var(rby) != "" && $(var(rby){s.len}) <= 64) {
		append_hf("Referred-By: <sip:$var(rby)@$var(rhost)>\r\n");
	}
	msg_apply_changes();
	$var(sk) = "refer_passed";
	route(STAT_INC);
	route(LOG_OK);
	if ($var(logok) == 1) {
		xlog("L_INFO", "call $ci: transfer to $var(rnum) asked by $si passed on\n");
	}
}
`)
	return b.String()
}
