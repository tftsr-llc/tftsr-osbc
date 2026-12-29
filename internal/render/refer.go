// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// Transfer by REFER, pass mode (docs/design/refer.md). Kamailio stays a proxy: a REFER and its NOTIFY progress are relayed inside the dialog when the side that
// asks is a trunk with refer "pass". The Refer-To is written anew at the SBC's own address, so that the transfer call is a new call under every rule. Nothing
// here ends a call: every refusal answers the one request, before the dialog module sees it.

// countyFIPS is a five-digit county code: the state or territory (the U.S. Census Bureau's ANSI/FIPS list, national_state2020.txt: 01-56 without
// 03, 07, 14, 43 and 52, then 60, 66, 69, 72, 74, 78) and the county, not 000. From a 911 center's REFER on an emergency call it counts as a FIPS code
// without being listed (owner decision, 2026-12-27).
const countyFIPS = "(0[1245689]|1[0-35-9]|[23][0-9]|4[0-24-9]|5[013-6]|6[069]|7[248])([0-9][0-9][1-9]|[0-9][1-9]0|[1-9]00)"

const (
	// maxReferMessage and maxSipfrag bound what is read of a REFER and of a NOTIFY body; a 911 center's REFER on an emergency call may carry a location.
	maxReferMessage          = 8192
	maxEmergencyReferMessage = 16384
	maxSipfrag               = 4096
)

func referOn(c config.Config) bool {
	for _, t := range c.Trunks {
		if t.ReferPolicy() == config.ReferPass {
			return true
		}
	}
	return false
}

// referPSAP says whether a trunk is marked as a 911 center (and passes transfers).
func referPSAP(c config.Config) bool {
	for _, t := range c.Trunks {
		if t.PSAP && t.ReferPolicy() == config.ReferPass {
			return true
		}
	}
	return false
}

// referHead is the tables of the transfer: the calls that are up, for a Replaces to be checked against (xdlg), and the transfer calls that are expected (xfer).
func referHead(callLife int, pair bool) string {
	copied := ""
	if pair {
		copied = "dmqreplicate=1;"
	}
	return fmt.Sprintf(`# Transfer by REFER (docs/design/refer.md): the calls that are up, and the transfer calls expected from the side a REFER went to.
modparam("htable", "htable", "xdlg=>size=14;autoexpire=%d;%s%s")
# written back when the service ends, and by osbc-keepcalls while it runs, so that the call a 911 center sends after a restart is still known
modparam("htable", "htable", "xfer=>size=8;autoexpire=60;%s%s")
# Holds no entry: its slot locks serialise the two routes of a token. A lock on a slot of xfer itself, held while other keys of xfer are read or written
# (each takes its own slot), could deadlock two workers.
modparam("htable", "htable", "xferlk=>size=8;")`, callLife, keepTable(keepcalls.TransferTable), copied, strings.Replace(keepTable(keepcalls.ExpectTable), "dbmode=0", "dbmode=1", 1), copied)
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
		for _, cond := range trunkTests(c, t, callerSource) {
			fmt.Fprintf(&b, "\t\tif (%s%s) {\n\t\t\t$var(%s) = 1;\n\t\t}\n", cond, link, mark)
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
	return referMay(c) + referGate(c, strings.Join(quoted, "|")) + referRewrite(c) + referPeer(c) + referReplaced(c) + referTokens(c) + `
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

// codeRegex is the transfer codes of a trunk as one expression.
func codeRegex(codes []string) string {
	parts := make([]string, 0, len(codes))
	for _, code := range codes {
		parts = append(parts, strings.NewReplacer("X", "[0-9]", "*", "[*]", "+", "[+]", ".", "[0-9]+").Replace(code))
	}
	return strings.Join(parts, "|")
}

// onLink is the condition that the caller came in on the trunk's own link, empty with one listener.
func onLink(c config.Config, t config.Trunk, v string) string {
	if len(c.Listen.All()) < 2 {
		return ""
	}
	return fmt.Sprintf(" && %s == \"%s\"", v, t.Local(c.Listen))
}

// callerSource and replacedSource are the addresses of the caller of this call and of the caller of the call a Replaces names, as kept. A call's caller was
// held against the ports and transports of the members when it came in (route[SRC_TRUSTED]); here the address says which trunks it can be.
var (
	callerSource   = source{addr: "$dlg_var(caller_ip)"}
	replacedSource = source{addr: "$var(bip)"}
)

// peerForCaller sets $var(rpeer) for a REFER the caller sent: its address is one of a trunk with refer_to "peer", on that trunk's link, and every trunk
// with the address says "peer" too.
func peerForCaller(c config.Config) string {
	if !slices.ContainsFunc(c.Trunks, func(t config.Trunk) bool { return t.ReferTo == config.ReferToPeer }) {
		return ""
	}
	var b strings.Builder
	b.WriteString("\t$var(rpok) = 0;\n\t$var(rpno) = 0;\n")
	for _, t := range sortedTrunks(c) {
		mark, link := "rpno", ""
		if t.ReferTo == config.ReferToPeer {
			mark, link = "rpok", onLink(c, t, "$dlg_var(cri)")
		}
		for _, cond := range trunkTests(c, t, callerSource) {
			fmt.Fprintf(&b, "\tif ($var(rask) == 1 && %s%s) {\n\t\t$var(%s) = 1;\n\t}\n", cond, link, mark)
		}
	}
	b.WriteString("\tif ($var(rpok) == 1 && $var(rpno) == 0) {\n\t\t$var(rpeer) = 1;\n\t}\n")
	return b.String()
}

func referGate(c config.Config, emergency string) string {
	var peers, codes strings.Builder
	for _, t := range sortedTrunks(c) {
		if t.ReferPolicy() != config.ReferPass {
			continue
		}
		name := regexp.QuoteMeta(t.Name)
		set := func(test string) {
			fmt.Fprintf(&peers, "\tif (%s) {\n\t\t$var(rpeer) = 1;\n\t}\n", test)
		}
		switch {
		case t.ReferTo == config.ReferToPeer:
			set(fmt.Sprintf("$var(rask) == 0 && $dlg_var(trunk_id) =~ \"^%s$\"", name))
		case t.ReferTo == "" && t.PSAP:
			set(fmt.Sprintf("$var(rpe) == 1 && $dlg_var(trunk_id) =~ \"^%s$\"", name))
		}
		if t.PSAP && len(t.TransferCodes) > 0 {
			fmt.Fprintf(&codes, "\tif ($var(rpsap) == 1 && $dlg_var(trunk_id) =~ \"^%s$\" && $var(rnum) =~ \"^(%s)$\") {\n\t\t$var(rdest) = 1;\n\t}\n", name, codeRegex(t.TransferCodes))
		}
	}
	peers.WriteString(peerForCaller(c))
	if referPSAP(c) {
		fmt.Fprintf(&codes, "\tif ($var(rpe) == 1 && $var(rnum) =~ \"^%s$\") {\n\t\t$var(rdest) = 1;\n\t}\n", countyFIPS)
	}
	var psap strings.Builder
	for _, t := range sortedTrunks(c) {
		if t.PSAP && t.ReferPolicy() == config.ReferPass {
			// answered: the variable set at the answer, or the dialog's state, which a copy of the dialog on the other node has
			fmt.Fprintf(&psap, "\tif ($var(rask) == 0 && ($dlg_var(answered) == \"1\" || $dlg(state) == 3 || $dlg(state) == 4) && $dlg_var(trunk_id) =~ \"^%s$\") {\n\t\t$var(rpsap) = 1;\n\t}\n", regexp.QuoteMeta(t.Name))
		}
	}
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
	# an emergency call is transferred only by the 911 center that answered it (the callee side), never by the caller's side
	$var(rem) = 0;
	if ($dlg_var(urgent) == "1" || $dlg_var(emergency) == "1" || $dlg_var(g911) == "1" || $dlg_var(lostc) == "1") {
		$var(rem) = 1;
	}
	$var(rpsap) = 0;
%[5]s	if ($var(rem) == 1 && $var(rpsap) != 1) {
		$var(rwhy) = "an emergency call is transferred only by the 911 center that answered it";
		route(REFER_NO);
	}
	# the 911 center's transfer of an emergency call may carry its location
	$var(rpe) = 0;
	if ($var(rem) == 1 && $var(rpsap) == 1) {
		$var(rpe) = 1;
	}
	if (is_method("NOTIFY")) {
		$var(rev) = "";
		if ($hdr(Event) != $null) {
			$var(rev) = $hdr(Event);
		} else if ($hdr(o) != $null) {
			$var(rev) = $hdr(o);
		}
		if ($(var(rev){s.len}) > 128 || $(var(rev){s.encode.hexa}) =~ "^(..)*00" || $var(rev) =~ "[\r\n]" || !($var(rev) =~ "^[ \t]*refer([ \t]*;[ \t]*id[ \t]*=[ \t]*[0-9]+)?[ \t]*$")) {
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
	if ($rb != $null && $(rb{s.len}) > 0 && !($var(rpe) == 1 && $cT =~ "^[ \t]*application/pidf[+]xml([ \t]*;|[ \t]*$)" && $(rb{s.len}) <= %[2]d)) {
		$var(rwhy) = "a body";
		route(REFER_NO);
	}
	if (($var(rpe) == 0 && $ml > %[2]d) || $ml > %[6]d) {
		$var(rwhy) = "a message that is too long";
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
	# the headers behind "?" are taken off the address and checked by name: Replaces (attended transfer), and for a 911 center's transfer of an emergency
	# call the location headers
	$var(rhdrs) = "";
	if (!($var(rv) =~ "[\r\n]") && $var(rv) =~ "^[^<>]*<[^<>?]*[?][^<>]*>[ \t]*$") {
		$var(rhdrs) = $(var(rv){re.subst,/^[^<>]*<[^<>?]*[?]([^<>]*)>.*$/\1/});
		$var(rv) = $(var(rv){re.subst,/[?][^<>]*>/>/});
	}
	# the target as sent, for a REFER that goes to the peer; the only escapes a user part may have are of # and *
	$var(rraw) = $(var(rv){re.subst,/^([^<]*<|[ 	]*)(sips?|tel):([^@;>,  	]+)([@;> 	].*)?$/\3/i});
	$var(rtel) = 0;
	if ($var(rv) =~ "^([^<]*<|[ \\t]*)tel:") {
		$var(rtel) = 1;
	}
	if ($var(rv) =~ "%%([^2]|2[^3aA]|2?$)") {
		$var(rwhy) = "Refer-To is not a plain address";
		route(REFER_NO);
	}
	$var(rv) = $(var(rv){s.unescape.user});
	# only an address: no headers left, no other method, one value
	if ($(var(rv){s.encode.hexa}) =~ "^(..)*00" || $var(rv) =~ "[\r\n%%?]" || $var(rv) =~ ";[ \t]*method[ \t]*=" || !($var(rv) =~ "^([^<>,]*<(sips?:[+*#A-Za-z0-9._-]+@[^<>, ]+|tel:[+]?[0-9*#]+(;[^<>, ]*)?)>|[ \t]*(sips?:[+*#A-Za-z0-9._-]+@[^<>,; ]+|tel:[+]?[0-9*#]+))[ \t]*$")) {
		$var(rwhy) = "Refer-To is not a plain address";
		route(REFER_NO);
	}
	$var(rnum) = $(var(rv){re.subst,/^([^<]*<|[ 	]*)(sips?|tel):([+*#A-Za-z0-9._-]+)([@;> 	].*)?$/\3/i});
	$var(rrep) = "";
	if ($var(rhdrs) != "") {
		if (!($var(rhdrs) =~ "^(replaces|geolocation|geolocation-routing|call-info)=[A-Za-z0-9._~!*():@+%%/;=-]*(&(replaces|geolocation|geolocation-routing|call-info)=[A-Za-z0-9._~!*():@+%%/;=-]*)*$") || $var(rhdrs) =~ "%%([01][0-9a-fA-F]|7[fF])" || $var(rhdrs) =~ "(^|&)replaces=.*&replaces=") {
			$var(rwhy) = "a header of Refer-To that is not passed on";
			route(REFER_NO);
		}
		if ($var(rpe) != 1 && !($var(rhdrs) =~ "^replaces=[^&]*$")) {
			$var(rwhy) = "only Replaces may follow the address";
			route(REFER_NO);
		}
		if ($var(rhdrs) =~ "(^|&)replaces=") {
			$var(rrep) = $(var(rhdrs){re.subst,/^(.*&)?replaces=([^&]*)(&.*)?$/\2/i});
		}
	}
	# who performs the transfer: the SBC (the call comes back), or the side that receives the REFER, which also looks a transfer code up
	$var(rpeer) = 0;
%[7]s	if ($var(rrep) != "") {
		$var(rpeer) = 0;
	}
	# without Replaces the target is a number; a 911 center's emergency transfer may also name a code (digits, * and #), and whatever the peer looks up
	if ($var(rrep) == "" && !($var(rnum) =~ "^[+]?[0-9]+$" && $(var(rnum){s.len}) <= 33) && !($var(rpe) == 1 && $var(rnum) =~ "^[+*#0-9]+$") && !($var(rpe) == 1 && $var(rpeer) == 1)) {
		$var(rwhy) = "Refer-To is not a number";
		route(REFER_NO);
	}
	if (!($var(rnum) =~ "^[+*#A-Za-z0-9._-]+$") || $(var(rnum){s.len}) > 64) {
		$var(rwhy) = "Refer-To is not a plain address";
		route(REFER_NO);
	}
	if ($var(rnum) =~ "^[+]?(%[3]s)$" && $var(rpe) != 1) {
		$var(rwhy) = "an emergency number is dialled, not transferred to";
		route(REFER_NO);
	}
	# what goes to the peer as sent is the target that was checked
	if ($var(rpeer) == 1 && $(var(rraw){s.unescape.user}) != $var(rnum)) {
		$var(rwhy) = "Refer-To is not a plain address";
		route(REFER_NO);
	}
	# an emergency destination: an emergency number, or for the 911 center a code listed for it or a county FIPS code on an emergency call
	$var(rdest) = 0;
	if ($var(rnum) =~ "^[+]?(%[3]s)$") {
		$var(rdest) = 1;
	}
%[8]s	# verified: the emergency came from a source that may say so (urgent alone can come from a marker anyone writes); only then is the transfer call given priority
	$var(rver) = 0;
	if ($dlg_var(emergency) == "1" || $dlg_var(g911) == "1" || $dlg_var(lostc) == "1" || $dlg_var(xemg) == "1") {
		$var(rver) = 1;
	}
	# attended transfer: the call named has to be one this SBC holds, with the sender of the REFER a party of it
	if ($var(rrep) != "") {
		$var(rdec) = $(var(rrep){s.unescape.user});
		if ($(var(rdec){s.encode.hexa}) =~ "^(..)*00" || !($var(rdec) =~ "^[!-:<-~]+(;(to|from)-tag=[!-:<-~]+)(;(to|from)-tag=[!-:<-~]+)$") || !($var(rdec) =~ ";to-tag=") || !($var(rdec) =~ ";from-tag=")) {
			$var(rwhy) = "Replaces is not a call with its two tags";
			route(REFER_NO);
		}
		$var(rcid) = $(var(rdec){s.select,0,;});
		$var(rtt) = $(var(rdec){re.subst,/^.*;to-tag=([^;]*).*$/\1/i});
		$var(rft) = $(var(rdec){re.subst,/^.*;from-tag=([^;]*).*$/\1/i});
		route(REFER_REPLACED);
		if ($var(xto) == "" || $var(xto) == "-") {
			$var(rwhy) = "Replaces does not name a call of the sender with a trunk on the other side";
			route(REFER_NO);
		}
		if ($var(xurg) == 1 && $var(rpsap) != 1) {
			$var(rwhy) = "an emergency call is replaced only for the 911 center";
			route(REFER_NO);
		}
		if ($var(xver) == 1) {
			$var(rver) = 1;
		}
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
`, maxSipfrag, maxReferMessage, emergency, c.Security.Limits.MaxRefers(), psap.String(), maxEmergencyReferMessage, peers.String(), codes.String())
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
	// route[REFER_GATE] refuses a call that is at its number already; REFERs handled at the same moment all pass it, so the number is settled here
	fmt.Fprintf(&b, `	# counted here, where the dialog is this request's own (dlg_manage), and checked again in the same step: REFERs sent back to back are handled by
	# several workers. Only a REFER that passed every other check is counted.
	sht_lock("xferlk=>refn|$dlg_var(ckey)");
	$var(refn) = 0;
	if ($dlg_var(refn) != $null) {
		$var(refn) = $(dlg_var(refn){s.int});
	}
	if ($var(refn) >= %d) {
		sht_unlock("xferlk=>refn|$dlg_var(ckey)");
		$var(rwhy) = "too many transfers of one call";
		route(REFER_NO);
	}
	$var(refn) = $var(refn) + 1;
	$dlg_var(refn) = $var(refn);
	sht_unlock("xferlk=>refn|$dlg_var(ckey)");
`, c.Security.Limits.MaxRefers())
	b.WriteString(`	$var(rby) = "";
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
	$var(rqs) = "";
	if ($var(rhdrs) != "") {
		$var(rqs) = "?" + $var(rhdrs);
	}
	$var(rusr) = $(var(rnum){s.escape.user});
	if ($var(rpeer) == 1) {
		route(REFER_PEER);
	}
	remove_hf_re("^(refer-to|r|referred-by|b)$");
	if ($var(rpeer) == 0) {
		append_hf("Refer-To: <sip:$var(rusr)@$var(rhost):$var(rport)$var(rtp)$var(rqs)>\r\n");
	} else if ($var(rtel) == 1) {
		append_hf("Refer-To: <tel:$var(rraw)$var(rqs)>\r\n");
	} else {
		append_hf("Refer-To: <sip:$var(rraw)@$var(phost)$var(rqs)>\r\n");
	}
	if ($var(rby) != "" && $(var(rby){s.len}) <= 64) {
		append_hf("Referred-By: <sip:$var(rby)@$var(rhost)>\r\n");
	}
	# the transfer call is expected from the side the REFER goes to: to route it to the replaced call's trunk, and to give an emergency its priority
	$var(rtx) = 0;
	if ($var(rver) == 1 && $var(rpsap) == 1) {
		$var(rtx) = 1;
	}
	if ($var(rpeer) == 0 && ($var(rtx) == 1 || $var(rrep) != "")) {
		$var(xkey) = "n:" + $var(rnum);
		$var(xv) = "" + $var(rtx) + "|-|" + $var(rdest);
		if ($var(rrep) != "") {
			$var(xkey) = "r:" + $(var(rcid){s.md5});
			$var(xv) = "" + $var(rtx) + "|" + $var(xto) + "|0";
		}
		route(XFER_KEEP);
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

// referReplaced is the routes of attended transfer. route[XDLG_KEEP] notes each answered call; route[REFER_REPLACED] finds the one a Replaces names, and
// only if the sender of the REFER is a party of it (the tags in the places they belong), and says which trunk is its other side. The SBC is a proxy: the
// Call-ID and tags are the same on both sides, so they are checked and passed on as they are.
func referReplaced(c config.Config) string {
	var b strings.Builder
	b.WriteString(`
# route[XDLG_KEEP]: a call is answered: the caller's address, the trunk, the two tags, and whether it is an emergency (marked at all, and verified).
route[XDLG_KEEP] {
	$var(xurg) = 0;
	if ($dlg_var(urgent) == "1" || $dlg_var(emergency) == "1" || $dlg_var(g911) == "1" || $dlg_var(lostc) == "1") {
		$var(xurg) = 1;
	}
	$var(xver) = 0;
	if ($dlg_var(emergency) == "1" || $dlg_var(g911) == "1" || $dlg_var(lostc) == "1" || $dlg_var(xemg) == "1") {
		$var(xver) = 1;
	}
	$var(xa) = "" + $dlg(from_tag);
	$var(xb) = "" + $tt;
	$sht(xdlg=>$dlg_var(ckey)) = "" + $dlg_var(caller_ip) + "|" + $dlg_var(trunk_id) + "|" + $(var(xa){s.encode.hexa}) + "|" + $(var(xb){s.encode.hexa}) + "|" + $var(xurg) + "|" + $var(xver) + "|" + $dlg_var(cri);
}

# route[REFER_REPLACED]: $var(rcid), $var(rtt), $var(rft) of a Replaces, $var(rc) 1 when the caller of this call asks. $var(xto): the trunk on the other side of
# the call named, "" when it is not the sender's, "-" when that side cannot be told apart; $var(xurg), $var(xver): that call's marks.
route[REFER_REPLACED] {
	$var(xto) = "";
	$var(xurg) = 0;
	$var(xver) = 0;
	$var(rck) = $(var(rcid){s.md5});
	if ($var(rck) == $dlg_var(ckey) || $sht(xdlg=>$var(rck)) == $null) {
		return;
	}
	$var(xv) = "" + $sht(xdlg=>$var(rck));
	$var(bip) = $(var(xv){s.select,0,|});
	$var(btrunk) = $(var(xv){s.select,1,|});
	$var(bft) = $(var(xv){s.select,2,|});
	$var(btt) = $(var(xv){s.select,3,|});
	$var(xurg) = $(var(xv){s.select,4,|}{s.int});
	$var(xver) = $(var(xv){s.select,5,|}{s.int});
	$var(bcri) = $(var(xv){s.select,6,|});
	$var(rfh) = $(var(rft){s.encode.hexa});
	$var(rth) = $(var(rtt){s.encode.hexa});
`)
	var sides strings.Builder
	for _, t := range sortedTrunks(c) {
		name := regexp.QuoteMeta(t.Name)
		var ours, theirs []string
		for _, cond := range trunkTests(c, t, callerSource) {
			ours = append(ours, fmt.Sprintf("(%s%s)", cond, onLink(c, t, "$dlg_var(cri)")))
		}
		for _, cond := range trunkTests(c, t, replacedSource) {
			theirs = append(theirs, fmt.Sprintf("(%s%s)", cond, onLink(c, t, "$var(bcri)")))
			fmt.Fprintf(&sides, "\tif (%s%s) {\n\t\tif ($var(xto) == \"\" || $var(xto) == \"%s\") {\n\t\t\t$var(xto) = \"%s\";\n\t\t} else {\n\t\t\t$var(xto) = \"-\";\n\t\t}\n\t}\n", cond, onLink(c, t, "$var(bcri)"), t.Name, t.Name)
		}
		// the sender of this REFER is trunk t: the callee of this call, or the caller at one of its addresses
		sender := fmt.Sprintf("($var(rc) == 0 && $dlg_var(trunk_id) =~ \"^%s$\")", name)
		if len(ours) > 0 {
			sender += fmt.Sprintf(" || ($var(rc) == 1 && (%s))", strings.Join(ours, " || "))
		}
		fmt.Fprintf(&b, "\tif (%s) {\n", sender)
		if len(theirs) > 0 {
			fmt.Fprintf(&b, "\t\tif ((%s) && $var(rfh) == $var(bft) && $var(rth) == $var(btt)) {\n\t\t\t$var(xto) = $var(btrunk);\n\t\t}\n", strings.Join(theirs, " || "))
		}
		fmt.Fprintf(&b, "\t\tif ($var(btrunk) =~ \"^%s$\" && $var(rfh) == $var(btt) && $var(rth) == $var(bft)) {\n\t\t\troute(REFER_SIDE);\n\t\t}\n\t}\n", name)
	}
	b.WriteString("}\n\n# route[REFER_SIDE]: the trunk the replaced call's caller is at.\nroute[REFER_SIDE] {\n")
	b.WriteString(sides.String())
	b.WriteString("\treturn;\n}\n")
	return b.String()
}

// sideGroups puts the trunks that share a source together: they are one side of a transfer. address is what a trunk's single address is known as (with its link,
// where that tells sides apart). Networks and names of proxy set members are held against the other trunks' too. The result is the group's name for each trunk
// with a source.
func sideGroups(c config.Config, address func(config.Trunk, string) string) map[string]string {
	type entry struct {
		at      string       // what tells links apart, "" with none
		net     netip.Prefix // or
		host    string       // the name of a member
		ofTrunk string
	}
	var seen []entry
	group := map[string]string{}
	for _, t := range sortedTrunks(c) {
		at := address(t, "")
		var mine []entry
		for _, ip := range sourcesOf(t) {
			if a, err := netip.ParseAddr(ip); err == nil {
				mine = append(mine, entry{at: at, net: netip.PrefixFrom(a, a.BitLen())})
			}
		}
		for _, m := range c.SIPMembers(t) {
			mine = append(mine, entry{at: at, net: m.Network, host: m.Host})
		}
		if len(mine) == 0 {
			continue
		}
		name := t.Name
		for _, e := range mine {
			for _, o := range seen {
				same := e.host != "" && e.host == o.host || e.host == "" && o.host == "" && e.net.Overlaps(o.net)
				if g := group[o.ofTrunk]; e.at == o.at && same && g != name {
					old := name
					name = g
					for k, v := range group {
						if v == old {
							group[k] = g
						}
					}
				}
			}
		}
		group[t.Name] = name
		for _, e := range mine {
			e.ofTrunk = t.Name
			seen = append(seen, e)
		}
	}
	return group
}

// referTokens is route[XFER_KEEP], which notes a transfer call that is expected, and route[XFER_TAKE], which knows it when its INVITE arrives: by the address
// the REFER went to and the number (or the replaced Call-ID) it named. There is one token for each REFER and side, whatever the side's addresses, and each
// ends on its own a minute after its REFER. The tokens of a side and number are one entry, "c|<side>|<key>": a list "<end>/<value>;...;." with the oldest
// first and a "." at the end. The entry's own expiry is renewed by every write, so it is the times in it that count.
func referTokens(c config.Config) string {
	// With several listeners an address is known on its link only. Not with the topology hidden: the Refer-To then names the one mask address, and which
	// listener the transfer call comes in on is not this side's link to tell.
	byLink := len(c.Listen.All()) > 1 && c.TopologyHiding == nil
	at := func(link string) string {
		if byLink {
			return "@" + link
		}
		return ""
	}
	address := func(t config.Trunk, ip string) string { return ip + at(t.Local(c.Listen)) }
	group := sideGroups(c, address)
	keys := map[string][]string{}    // what the expected call of a side is noted under
	callers := map[string][]string{} // the tests that say a call's caller is on that side
	wide := map[string][]string{}    // for a side with networks or names: the tests that say a packet is from one of them
	tested := map[string]bool{}
	for _, t := range sortedTrunks(c) {
		g, ok := group[t.Name]
		if !ok {
			continue
		}
		link := ""
		if byLink {
			link = fmt.Sprintf(" && $dlg_var(cri) == \"%s\"", t.Local(c.Listen))
		}
		addresses := slices.Clone(sourcesOf(t))
		for _, m := range c.SIPMembers(t) {
			if ip := m.Single(); ip != "" && !slices.Contains(addresses, ip) {
				addresses = append(addresses, ip)
			}
		}
		for _, ip := range addresses {
			if k := address(t, ip); !slices.Contains(keys[g], k) {
				keys[g] = append(keys[g], k)
			}
		}
		for _, cond := range trunkTests(c, t, callerSource) {
			if test := cond + link; !tested[g+"\n"+test] {
				tested[g+"\n"+test] = true
				callers[g] = append(callers[g], test)
			}
		}
		for _, m := range c.SIPMembers(t) {
			if m.Single() != "" {
				continue
			}
			cond := memberCond(m)
			if byLink {
				cond = fmt.Sprintf("$Ri == \"%s\" && %s", t.Local(c.Listen), cond)
			}
			if !slices.Contains(wide[g], cond) {
				wide[g] = append(wide[g], cond)
			}
		}
	}
	for g := range wide {
		keys[g] = append(keys[g], "s:"+g)
	}
	// from any other address of a network or name: the side is noted under its own name too
	var bySide strings.Builder
	for _, g := range slices.Sorted(maps.Keys(wide)) {
		for _, cond := range wide[g] {
			fmt.Fprintf(&bySide, "\tif ($sht(xfer=>p|$var(xk)) == $null && (%s)) {\n\t\t$var(xk) = \"s:%s|\" + $var(xkey);\n\t}\n", cond, g)
		}
	}
	var b strings.Builder
	b.WriteString("\n# route[XFER_KEEP]: $var(xkey) and $var(xv) (\"<priority>|<trunk or ->|<destination>\") for the side the REFER goes to; each of its addresses\n# names the side.\nroute[XFER_KEEP] {\n")
	// With networks or names a caller can be of two sides that are not one here, and at an address no side lists. The first side it is of then holds the token,
	// whatever is noted for the others leads to it, and so does the caller's own address.
	side := func(test, g string, wideSide bool) {
		if wideSide {
			fmt.Fprintf(&b, "\t\tif (%s) {\n\t\t\t$var(xfirst) = 0;\n\t\t\tif ($var(xside) =~ \"^a:\") {\n\t\t\t\t$var(xside) = \"g:%s\";\n\t\t\t\t$var(xfirst) = 1;\n\t\t\t}\n", test, g)
		} else {
			fmt.Fprintf(&b, "\t\tif (%s) {\n\t\t\t$var(xside) = \"g:%s\";\n", test, g)
		}
		for _, k := range keys[g] {
			if wideSide {
				fmt.Fprintf(&b, "\t\t\t$var(xp) = \"%s|\" + $var(xkey);\n\t\t\troute(XFER_NOTE);\n", k)
			} else {
				fmt.Fprintf(&b, "\t\t\t$sht(xfer=>p|%s|$var(xkey)) = $var(xside);\n", k)
			}
		}
		b.WriteString("\t\t}\n")
	}
	own := "\t\t$sht(xfer=>p|$dlg_var(caller_ip)" + at("$dlg_var(cri)") + "|$var(xkey)) = $var(xside);\n"
	b.WriteString("\tif ($var(rc) == 0) {\n\t\t$var(xside) = \"a:\" + $dlg_var(caller_ip);\n" + own)
	for _, g := range slices.Sorted(maps.Keys(callers)) {
		tests := callers[g]
		if byLink && len(tests) > 1 {
			tests = make([]string, len(callers[g]))
			for i, test := range callers[g] {
				tests[i] = "(" + test + ")"
			}
		}
		side(strings.Join(tests, " || "), g, len(wide) > 0)
	}
	if len(wide) > 0 {
		b.WriteString(own)
	}
	b.WriteString("\t} else {\n\t\t$var(xside) = \"t:\" + $dlg_var(trunk_id);\n")
	for _, t := range sortedTrunks(c) {
		if g, ok := group[t.Name]; ok {
			side(fmt.Sprintf("$dlg_var(trunk_id) =~ \"^%s$\"", regexp.QuoteMeta(t.Name)), g, false)
		}
	}
	b.WriteString("\t\tif ($dlg_var(trunk_dyn) == 1 && $dlg_var(trunk_ip) != $null) {\n\t\t\t$sht(xfer=>p|$dlg_var(trunk_ip)" + at("$dlg_var(tloc)") + "|$var(xkey)) = $var(xside);\n\t\t}\n\t}\n\troute(XFER_ADD);\n}\n")
	if len(wide) > 0 {
		// a later side of a caller does not take over what leads to a token that another transfer awaits there
		b.WriteString(`
# route[XFER_NOTE]: $var(xp) ("<address or name>|<key>") leads to the side $var(xside). When that is not the first side of the caller ($var(xfirst)), what leads
# to a token still pending on another side stays.
route[XFER_NOTE] {
	if ($var(xfirst) != 1 && $sht(xfer=>p|$var(xp)) != $null) {
		$var(xo) = "" + $sht(xfer=>p|$var(xp));
		$var(xo) = $var(xo) + "|" + $var(xkey);
		if ($sht(xfer=>c|$var(xo)) != $null) {
			$var(xl) = "" + $sht(xfer=>c|$var(xo));
			route(XFER_PRUNE);
			if ($var(xl) != ".") {
				return;
			}
		}
	}
	$sht(xfer=>p|$var(xp)) = $var(xside);
}
`)
	}
	linked := ""
	if byLink {
		linked = ` "@" + $Ri +`
	}
	b.WriteString(`
# route[XFER_ADD]: one more call is expected under the side and $var(xkey) (two transfers to one number may be under way).
route[XFER_ADD] {
	$var(xs) = $var(xside) + "|" + $var(xkey);
	sht_lock("xferlk=>$var(xs)");
	$var(xl) = ".";
	if ($sht(xfer=>c|$var(xs)) != $null) {
		$var(xl) = "" + $sht(xfer=>c|$var(xs));
	}
	route(XFER_PRUNE);
	# the new one goes behind the others, before the "."
	$var(xe) = "" + ($Ts + 60) + "/" + $var(xv) + ";.";
	if ($var(xl) == ".") {
		$var(xl) = $var(xe);
	} else {
		$var(xlen) = $(var(xl){s.len}) - 1;
		$var(xl) = $(var(xl){s.substr,0,$var(xlen)}) + $var(xe);
	}
	$sht(xfer=>c|$var(xs)) = $var(xl);
	sht_unlock("xferlk=>$var(xs)");
}

# route[XFER_PRUNE]: $var(xl), the tokens of one side and key, without those that have ended, and short enough that the list stays in a variable (the
# oldest go first: their calls are then ordinary new calls).
route[XFER_PRUNE] {
	while ($var(xl) != "." && ($(var(xl){s.len}) > 1600 || $(var(xl){s.select,0,/}{s.int}) <= $Ts)) {
		$var(xlen) = $(var(xl){s.select,0,;}{s.len}) + 1;
		$var(xl) = $(var(xl){s.substr,$var(xlen),0});
	}
}

# route[XFER_TAKE]: a new INVITE of a trusted source: is it a transfer call that is expected? A retransmission of the same request (Call-ID, From tag, CSeq,
# branch and sender) gets the answer its first copy got. So do up to three further tries of the same call (Call-ID, From tag and sender, a higher CSeq), as
# after an authentication challenge; nothing else does.
route[XFER_TAKE] {
	# a call that replaces one this SBC holds may only replace (RFC 3891), expected or not (late, another address): it never becomes a new call to a number.
	# Not one to an emergency destination: the SBC makes no such call refusable.
	$var(xsos) = 0;
	route(GUARANTEE);
	if ($var(g911) == 1 || $(ru{s.tolower}) =~ "^urn:service:sos([.][a-z0-9_.-]+)?(;.*)?$") {
		$var(xsos) = 1;
	}
	$var(xheld) = 0;
	if ($var(xsos) == 0 && $hdr(Replaces) != $null && $sht(xdlg=>$(hdr(Replaces){s.select,0,;}{s.trim}{s.md5})) != $null) {
		$var(xheld) = 1;
		append_hf("Require: replaces\r\n");
	}
	$var(xkey) = "";
	if ($hdr(Replaces) != $null) {
		$var(xkey) = "r:" + $(hdr(Replaces){s.select,0,;}{s.trim}{s.md5});
	} else if ($rU != $null) {
		$var(xkey) = "n:" + $(rU{s.unescape.user});
	}
	if ($var(xkey) == "" || $via0(branch) == $null) {
		return;
	}
	$var(xk) = $si +` + linked + ` "|" + $var(xkey);
`)
	b.WriteString(bySide.String())
	b.WriteString(`	if ($sht(xfer=>p|$var(xk)) == $null) {
		return;
	}
	$var(xs) = "" + $sht(xfer=>p|$var(xk));
	$var(xs) = $var(xs) + "|" + $var(xkey);
	$var(xb) = $via0(branch) + " " + $via0(host) + " " + $via0(port);
	$var(xm) = "b|" + $(ci{s.md5}) + $(ft{s.md5}) + $cs + "|" + $(var(xb){s.md5}) + "|" + $var(xk);
	$var(xr) = "t|" + $(ci{s.md5}) + $(ft{s.md5}) + "|" + $var(xk);
	$var(xv) = "";
	sht_lock("xferlk=>$var(xs)");
	if ($sht(xfer=>$var(xm)) != $null) {
		$var(xv) = "" + $sht(xfer=>$var(xm));
	} else if ($sht(xfer=>$var(xr)) != $null) {
		# another try of a call that was recognised: "<CSeq>/<tries>/<value>"; it takes no other token
		$var(xo) = "" + $sht(xfer=>$var(xr));
		if ($(cs{s.int}) > $(var(xo){s.select,0,/}{s.int}) && $(var(xo){s.select,1,/}{s.int}) < 3) {
			$var(xv) = $(var(xo){s.select,2,/});
			$var(xtry) = $(var(xo){s.select,1,/}{s.int}) + 1;
			$sht(xfer=>$var(xr)) = "" + $cs + "/" + $var(xtry) + "/" + $var(xv);
			$sht(xfer=>$var(xm)) = $var(xv);
		}
	} else if ($sht(xfer=>c|$var(xs)) != $null) {
		$var(xl) = "" + $sht(xfer=>c|$var(xs));
		route(XFER_PRUNE);
		if ($var(xl) != ".") {
			# the oldest is taken
			$var(xe) = $(var(xl){s.select,0,;});
			$var(xv) = $(var(xe){s.select,1,/});
			$var(xlen) = $(var(xe){s.len}) + 1;
			$var(xl) = $(var(xl){s.substr,$var(xlen),0});
			$sht(xfer=>$var(xm)) = $var(xv);
			$sht(xfer=>$var(xr)) = "" + $cs + "/0/" + $var(xv);
		}
		if ($var(xl) == ".") {
			$sht(xfer=>c|$var(xs)) = $null;
		} else {
			$sht(xfer=>c|$var(xs)) = $var(xl);
		}
	}
	sht_unlock("xferlk=>$var(xs)");
	if ($var(xv) == "") {
		return;
	}
	$var(xto) = $(var(xv){s.select,1,|});
	if ($var(xto) != "-") {
		$avp(xrt) = $var(xto);
	}
	# an expected call whose replaced call has ended meanwhile: it replaces or fails all the same
	if ($var(xsos) == 0 && $hdr(Replaces) != $null && $var(xheld) == 0) {
		append_hf("Require: replaces\r\n");
	}
	if ($(var(xv){s.select,0,|}) == "1") {
		setflag(8);
		# a marker the SBC verified and an emergency destination: never refused by a limit, as a dialled emergency number
		if ($(var(xv){s.select,2,|}) == "1") {
			setflag(5);
		}
`)
	if c.Emergency != nil {
		// as a strong emergency marker: the class (reserve, rate limits, routing), and it rings until a side ends it (route[NINE_WAIT])
		b.WriteString("\t\tsetflag(2);\n\t\tsetflag(3);\n\t\tsetflag(4);\n")
	}
	b.WriteString(`		$var(sk) = "transfer_emergency";
		route(STAT_INC);
	}
}
`)
	return b.String()
}

// referPeer is route[REFER_PEER]: $var(phost), the host of a Refer-To that the side receiving the REFER is to perform: that side's own address, so nothing
// of this network is in it. $var(rc) is 1 when the caller of the call asked (the trunk receives), 0 when the callee did (the caller receives).
func referPeer(c config.Config) string {
	var b strings.Builder
	b.WriteString("\n# route[REFER_PEER]: the address of the side that receives the REFER.\nroute[REFER_PEER] {\n\tif ($var(rc) == 0) {\n\t\t$var(phost) = $dlg_var(caller_ip);\n\t\tif ($var(phost) =~ \":\") {\n\t\t\t$var(phost) = \"[\" + $var(phost) + \"]\";\n\t\t}\n\t\treturn;\n\t}\n")
	b.WriteString("\t$var(phost) = $dlg_var(trunk_ip);\n")
	for _, t := range sortedTrunks(c) {
		host := t.Host
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		tp := ""
		if t.Transport != "" && t.Transport != "udp" {
			tp = ";transport=" + t.Transport
		}
		fmt.Fprintf(&b, "\tif ($dlg_var(trunk_id) =~ \"^%s$\") {\n\t\t$var(phost) = \"%s:%d%s\";\n\t}\n", regexp.QuoteMeta(t.Name), host, t.Port, tp)
	}
	b.WriteString("}\n")
	return b.String()
}
