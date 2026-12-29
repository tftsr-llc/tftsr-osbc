// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"slices"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// The copies of an emergency call (and of a test call) that the signalling service sends to the i3 logging service (docs/I3-LOGGING.md): every SIP message
// it receives and sends for the call, whole, as HEP 3 over loopback. Unlike a capture feed there is no queue: a datagram to this host does not wait.
const (
	i3MaxCopy = 65000 // a longer message does not fit a datagram with its HEP fields; it is counted and not copied
	i3MaxPPS  = 50    // copies a second of one call, each way and (received) each address: whoever knows the Call-ID cannot fill the log
	i3Linger  = 120   // seconds a call that ended is still filed: its BYE and the answer to it, and their retransmissions
	i3Peers   = 8     // addresses a call can use: the caller's and those it is sent to (failover, overflow)
)

// i3Head is the modules and tables of the copies. capture says that a feed has loaded and set the sending module already.
func i3Head(capture, dmq bool, keep int) string {
	var b strings.Builder
	b.WriteString("# The copies of emergency calls for the i3 logging service (docs/I3-LOGGING.md).\n")
	if !capture {
		b.WriteString("loadmodule \"siptrace.so\"\n")
		b.WriteString("modparam(\"siptrace\", \"trace_to_database\", 0)\nmodparam(\"siptrace\", \"trace_on\", 1)\nmodparam(\"siptrace\", \"hep_mode_on\", 1)\n")
		b.WriteString("modparam(\"siptrace\", \"hep_version\", 3)\n")
	}
	replicate := ""
	if dmq {
		replicate = "dmqreplicate=1;"
	}
	fmt.Fprintf(&b, "modparam(\"htable\", \"htable\", \"i3call=>size=12;autoexpire=%d;%s%s\")\nmodparam(\"htable\", \"htable\", \"i3rate=>size=8;autoexpire=3;\")\nmodparam(\"htable\", \"htable\", \"i3done=>size=10;autoexpire=%d;%s\")", keep, keepTable(keepcalls.I3Table), replicate, keep, replicate)
	return b.String()
}

// i3Routes are the routes of the copies (messageHooks calls them).
func i3Routes(c config.Config, lost bool) string {
	var b strings.Builder
	cause := ""
	if lost {
		cause = `
	if ($var(lostcall) == 1) {
		$sht(i3done=>$var(i3rk)) = "default ,";
		if ($var(lost) != "" && $var(rt) == $var(lost)) {
			$sht(i3done=>$var(i3rk)) = "lost ,";
		}
		if ($var(ovf) == 1) {
			$sht(i3done=>$var(i3rk)) = "overflow ,";
		}
	}`
	}
	fmt.Fprintf(&b, `
# route[I3_START]: an emergency call or a test call that is admitted (it has its dialog). Its identifiers (route[I3_IDS]) are kept for the messages that follow,
# with its From tag, its two sides and the addresses it uses, under a digest of the Call-ID (which may be long); the INVITE, which was received before there was
# anything to file it under, is copied, and the start of the SBC's handling of the call is marked (CallStart). One call for a Call-ID is admitted at a time, so a
# later one takes the place of one that ended.
route[I3_START] {
	if ($ci == $null || $var(i3c) == "" || $var(i3i) == "") {
		return;
	}
	$var(i3key) = $(ci{s.md5});
	route(I3_SIDES);
	# this admission's own mark: a retry has the same Call-ID, and behind an element that names the call the same identifiers
	$var(i3tok) = "" + $Ts + "." + $pp + "." + $mi;
	$var(i3v) = $ft + " " + $var(i3c) + " " + $var(i3i) + " " + $var(i3from) + " " + $var(i3to) + " " + $var(i3tok) + " ," + $si + ",";
	$sht(i3call=>$var(i3key)) = $var(i3v);
	$var(i3rk) = "r|" + $var(i3tok);
	$sht(i3done=>$var(i3rk)) = "route ,";`+cause+`
	# what the end of the call will need is kept with the dialog too
	$dlg_var(i3key) = $var(i3key);
	$dlg_var(i3ci) = $ci;
	$dlg_var(i3c) = $var(i3c);
	$dlg_var(i3i) = $var(i3i);
	$dlg_var(i3from) = $var(i3from);
	$dlg_var(i3to) = $var(i3to);
	$dlg_var(i3tok) = $var(i3tok);
	$var(i3dir) = "in";
	$var(i3len) = $ml;
	route(I3_SEND);
	$var(i3dir) = "start";
	$var(i3len) = 0;
	route(I3_SEND);
}

# route[I3_END]: the call of the dialog at hand is over (CallEnd): its dialog ended or failed, or the SBC refused it without a transaction. In a dialog's event
# the message at hand need not be the call's, so everything comes from what was kept with the dialog.
route[I3_END] {
	if ($dlg_var(i3key) == $null) {
		return;
	}
	$var(i3key) = $dlg_var(i3key);
	$var(i3ci) = $dlg_var(i3ci);
	$var(i3c) = "" + $dlg_var(i3c);
	$var(i3i) = "" + $dlg_var(i3i);
	$var(i3from) = $dlg_var(i3from);
	$var(i3to) = $dlg_var(i3to);
	$var(i3tok) = $dlg_var(i3tok);
	route(I3_END_ONCE);
}

# route[I3_END_LOCAL]: a BYE the SBC made. Kamailio skips the dialog's event for a few of these, so the end is marked here as well.
route[I3_END_LOCAL] {
	if ($ci == $null) {
		return;
	}
	$var(i3key) = $(ci{s.md5});
	$var(i3v) = "" + $sht(i3call=>$var(i3key));
	if ($var(i3v) == "") {
		return;
	}
	$var(i3ci) = $ci;
	$var(i3c) = $(var(i3v){s.select,1, });
	$var(i3i) = $(var(i3v){s.select,2, });
	$var(i3from) = $(var(i3v){s.select,3, });
	$var(i3to) = $(var(i3v){s.select,4, });
	$var(i3tok) = $(var(i3v){s.select,5, });
	route(I3_END_ONCE);
}

# route[I3_END_ONCE]: one CallEnd an admitted call, however many ways its end is seen (a BYE of each side, the SBC's own and then the peer's). A newer call that reused the
# Call-ID keeps its entry: only the entry of the call that ended is shortened.
route[I3_END_ONCE] {
	$var(i3k) = $var(i3key) + "|" + $var(i3tok);
	sht_lock("i3done=>$var(i3k)");
	if ($sht(i3done=>$var(i3k)) != $null) {
		sht_unlock("i3done=>$var(i3k)");
		return;
	}
	$sht(i3done=>$var(i3k)) = 1;
	sht_unlock("i3done=>$var(i3k)");
	$var(i3rk) = "r|" + $var(i3tok);
	$sht(i3done=>$var(i3rk)) = $null;
	$var(i3v) = "" + $sht(i3call=>$var(i3key));
	if ($var(i3v) != "" && $(var(i3v){s.select,5, }) == $var(i3tok)) {
		$shtex(i3call=>$var(i3key)) = %d;
	}
	$var(i3v) = "- " + $var(i3c) + " " + $var(i3i);
	$var(i3dir) = "end";
	$var(i3len) = 0;
	route(I3_SEND);
}

# route[I3_RX]: a message received. It is of a kept call when it has that Call-ID, the caller's tag (in From, or in To when the other side speaks) and comes
# from an address of the call: who only knows the Call-ID files nothing.
route[I3_RX] {
	if ($ci == $null || $rm == "KDMQ") {
		return;
	}
	$var(i3key) = $(ci{s.md5});
	$var(i3v) = "" + $sht(i3call=>$var(i3key));
	if ($var(i3v) == "") {
		return;
	}
	$var(i3t) = $(var(i3v){s.select,0, });
	if ($ft != $var(i3t) && $tt != $var(i3t)) {
		return;
	}
	$var(i3p) = $(var(i3v){s.select,6, });
	$var(i3q) = "," + $si + ",";
	$var(i3s) = 1;
	if ($(var(i3p){s.replace,$var(i3q),}) == $var(i3p)) {
		route(I3_SOURCE);
	}
	if ($var(i3s) == 1) {
		# a new call under the Call-ID of one that has ended is not that call's
		$var(i3rk) = "r|" + $(var(i3v){s.select,5, });
		if (is_method("INVITE") && $tt == $null && $sht(i3done=>$var(i3rk)) == $null) {
			return;
		}
		route(I3_COPY_IN);
	}
}

route[I3_COPY_IN] {
	route(I3_SIDES);
	$var(i3dir) = "in";
	$var(i3len) = $ml;
	route(I3_SEND);
}

# route[I3_SIDES]: where the message received came from and went to.
route[I3_SIDES] {
	$var(i3h) = $si;
	$var(i3l) = $Ri;
	if ($var(i3h) =~ ":") {
		$var(i3h) = "[" + $var(i3h) + "]";
	}
	if ($var(i3l) =~ ":") {
		$var(i3l) = "[" + $var(i3l) + "]";
	}
	$var(i3from) = $pr + ":" + $var(i3h) + ":" + $sp;
	$var(i3to) = $pr + ":" + $var(i3l) + ":" + $Rp;
}

# route[I3_TX]: a message about to be sent, as it will be.
route[I3_TX] {
	if ($ci == $null || $rm == "KDMQ") {
		return;
	}
	$var(i3key) = $(ci{s.md5});
	$var(i3v) = "" + $sht(i3call=>$var(i3key));
	if ($var(i3v) == "") {
		return;
	}
	$var(i3t) = $(var(i3v){s.select,0, });
	if ($ft != $var(i3t) && $tt != $var(i3t)) {
		return;
	}
	# an address the call is sent to is one it may be heard from. Written only when it is new: a write starts the entry's life again.
	$var(i3q) = "," + $sndto(ip) + ",";
	$var(i3p) = $(var(i3v){s.select,6, });
	if ($(var(i3p){s.replace,$var(i3q),}) == $var(i3p)) {
		# read again under the lock: another send of the call may be adding one
		sht_lock("i3call=>$var(i3key)");
		$var(i3w) = "" + $sht(i3call=>$var(i3key));
		$var(i3p) = $(var(i3w){s.select,6, });
		if ($var(i3w) != "" && $(var(i3p){s.replace,$var(i3q),}) == $var(i3p) && $(var(i3p){s.count,,}) <= %d) {
			$sht(i3call=>$var(i3key)) = $var(i3w) + $sndto(ip) + ",";
		}
		sht_unlock("i3call=>$var(i3key)");
	}
	$var(i3h) = $sndfrom(ip);
	$var(i3l) = $sndto(ip);
	if ($var(i3h) =~ ":") {
		$var(i3h) = "[" + $var(i3h) + "]";
	}
	if ($var(i3l) =~ ":") {
		$var(i3l) = "[" + $var(i3l) + "]";
	}
	$var(i3pi) = $sndfrom(proto);
	route(I3_PROTO);
	$var(i3from) = $var(i3pn) + ":" + $var(i3h) + ":" + $sndfrom(port);
	$var(i3pi) = $sndto(proto);
	route(I3_PROTO);
	$var(i3to) = $var(i3pn) + ":" + $var(i3l) + ":" + $sndto(port);
	# a call being sent to a trunk (no tag of the far side yet)
	if ($tt == $null && $(snd(buf){s.select,0, }) == "INVITE") {
		route(I3_ROUTE);
	}
	$var(i3dir) = "out";
	$var(i3len) = $(snd(buf){s.len});
	route(I3_SEND);
}

# route[I3_ROUTE]: where the call is being sent and why (Route), once for each address it goes to: the first as the routing chose it (by the location's answer,
# the default trunk, or the trunk's own route), a later one because the one before failed, or (route[I3_MOVED]) to the default trunk. The call's value here is
# "<cause of the next> ,<addresses sent to>," and is gone once the call has ended.
route[I3_ROUTE] {
	$var(i3rk) = "r|" + $(var(i3v){s.select,5, });
	$var(i3d) = "," + $sndto(ip) + ":" + $sndto(port) + ",";
	sht_lock("i3done=>$var(i3rk)");
	$var(i3w) = "" + $sht(i3done=>$var(i3rk));
	if ($var(i3w) == "") {
		sht_unlock("i3done=>$var(i3rk)");
		return;
	}
	$var(i3why) = $(var(i3w){s.select,0, });
	$var(i3p) = $(var(i3w){s.select,1, });
	if ($(var(i3p){s.replace,$var(i3d),}) != $var(i3p)) {
		sht_unlock("i3done=>$var(i3rk)");
		return;
	}
	# a call sent to several trunks at once (route[FORK_BRANCHES] marks it) says "parallel" for the addresses after the first
	$var(i3nx) = "failover";
	if ($sht(i3done=>"f|" + $(var(i3v){s.select,5, })) != $null) {
		$var(i3nx) = "parallel";
	}
	$sht(i3done=>$var(i3rk)) = $var(i3nx) + " " + $var(i3p) + $sndto(ip) + ":" + $sndto(port) + ",";
	sht_unlock("i3done=>$var(i3rk)");
	# the URI it is sent to is the one in the message as it goes out
	$var(i3uri) = $(snd(buf){s.select,1, });
	$var(i3dir) = "route:" + $var(i3why);
	$var(i3len) = 0;
	route(I3_SEND);
}

# route[I3_MOVED]: a call routed by location is moved to the default trunk (its chosen trunk could not take it): the next Route says so.
route[I3_MOVED] {
	if ($dlg_var(i3tok) == $null) {
		return;
	}
	$var(i3rk) = "r|" + $dlg_var(i3tok);
	sht_lock("i3done=>$var(i3rk)");
	$var(i3w) = "" + $sht(i3done=>$var(i3rk));
	if ($var(i3w) != "") {
		$sht(i3done=>$var(i3rk)) = "overflow " + $(var(i3w){s.select,1, });
	}
	sht_unlock("i3done=>$var(i3rk)");
}

# route[I3_PROTO]: the name of the protocol number $var(i3pi) of a sending address.
route[I3_PROTO] {
	$var(i3pn) = "udp";
	if ($var(i3pi) == 2) {
		$var(i3pn) = "tcp";
	}
	if ($var(i3pi) == 3) {
		$var(i3pn) = "tls";
	}
}
`, i3Linger, i3Peers+1)
	// every address a trunk is configured to send from: the SBC acts on a message from one the call was never sent to (a PSAP's second node)
	b.WriteString("\n# route[I3_SOURCE]: $var(i3s) = 1 when the source is an address of a trunk. With the call's tag it is enough for a message to be of the call.\nroute[I3_SOURCE] {\n\t$var(i3s) = 0;\n")
	for _, cond := range i3TrunkTests(c) {
		fmt.Fprintf(&b, "\tif (%s) {\n\t\t$var(i3s) = 1;\n\t}\n", cond)
	}
	b.WriteString("}\n")
	// the mark is made here and only here, from the identifiers the script settled on and the Call-ID the parser read, which comes last
	fmt.Fprintf(&b, `
route[I3_SEND] {
	if ($var(i3dir) != "end") {
		$var(i3ci) = $ci;
	}
	$var(i3k) = "" + $var(i3key) + "|" + $var(i3dir) + "|" + $Ts;
	if ($var(i3dir) == "in") {
		$var(i3k) = $var(i3k) + "|" + $si;
	}
	# $shtinc does nothing to an item that is not there: it is made first, under the lock
	sht_lock("i3rate=>$var(i3k)");
	if ($sht(i3rate=>$var(i3k)) == $null) {
		$sht(i3rate=>$var(i3k)) = 0;
	}
	$var(i3n) = $shtinc(i3rate=>$var(i3k));
	sht_unlock("i3rate=>$var(i3k)");
	if ($var(i3n) > %d || $var(i3len) > %d) {
		$var(sk) = "i3_dropped";
		route(STAT_INC);
		return;
	}
	$var(i3corr) = "i3|" + $var(i3dir) + "|" + $(var(i3v){s.select,1, }) + "|" + $(var(i3v){s.select,2, }) + "|" + $var(i3ci);
	if ($var(i3dir) == "start" || $var(i3dir) == "end") {
		# a mark of the call, not a message
		$var(i3r) = sip_trace_msg("call mark", "$var(i3from)", "$var(i3to)", "sip:127.0.0.1:%d;transport=udp", "$var(i3corr)");
	} else if ($(var(i3dir){s.substr,0,6}) == "route:") {
		$var(i3r) = sip_trace_msg("$var(i3uri)", "$var(i3from)", "$var(i3to)", "sip:127.0.0.1:%d;transport=udp", "$var(i3corr)");
	} else if ($var(i3dir) == "in") {
		$var(i3r) = sip_trace_msg("$mb", "$var(i3from)", "$var(i3to)", "sip:127.0.0.1:%d;transport=udp", "$var(i3corr)");
	} else {
		$var(i3r) = sip_trace_msg("$snd(buf)", "$var(i3from)", "$var(i3to)", "sip:127.0.0.1:%d;transport=udp", "$var(i3corr)");
	}
	$var(sk) = "i3_copied";
	if ($var(i3r) < 0) {
		$var(sk) = "i3_dropped";
	}
	route(STAT_INC);
}`, i3MaxPPS, i3MaxCopy, config.I3Port, config.I3Port, config.I3Port, config.I3Port)
	return b.String()
}

// i3TrunkTests are the conditions that the source is some trunk's (trunkTests), each once: the written addresses in order, then the members of proxy sets.
func i3TrunkTests(c config.Config) []string {
	var written, members []string
	for _, t := range c.Trunks {
		written = append(written, sourcesOf(t)...)
	}
	slices.Sort(written)
	written = slices.Compact(written)
	for k, ip := range written {
		written[k] = fmt.Sprintf("$si == \"%s\"", ip)
	}
	for _, t := range c.Trunks {
		for _, cond := range memberSourceTests(c, t, packetSource) {
			if !slices.Contains(written, cond) && !slices.Contains(members, cond) {
				members = append(members, cond)
			}
		}
	}
	return append(written, members...)
}
