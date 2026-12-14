// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The copies of an emergency call (and of a test call) that the signalling service sends to the i3 logging service (docs/I3-LOGGING.md): every SIP message
// it receives and sends for the call, whole, as HEP 3 over loopback. Unlike a capture feed there is no queue: a datagram to this host does not wait.
const (
	i3MaxCopy = 65000 // a longer message does not fit a datagram with its HEP fields; it is counted and not copied
	i3MaxPPS  = 50    // copies a second filed under one Call-ID: whoever knows it cannot fill the log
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
	fmt.Fprintf(&b, "modparam(\"htable\", \"htable\", \"i3call=>size=12;autoexpire=%d;%s\")\nmodparam(\"htable\", \"htable\", \"i3rate=>size=8;autoexpire=3;\")", keep, replicate)
	return b.String()
}

// i3Routes are the routes of the copies. A capture feed or LoST routing already has the event routes, which then call these.
func i3Routes(capture, lost, dmq bool, dmqPort int) string {
	var b strings.Builder
	if !capture && !lost {
		b.WriteString("\nevent_route[core:pre-routing] {\n")
		if dmq {
			fmt.Fprintf(&b, "\tif ($Rp == %d) {\n\t\treturn;\n\t}\n", dmqPort)
		}
		b.WriteString("\troute(I3_RX);\n}\n")
	}
	if !capture {
		b.WriteString("\nonsend_route {\n\troute(I3_TX);\n}\n")
	}
	b.WriteString(`
# route[I3_START]: an emergency call or a test call has its identifiers (route[I3_IDS]): they are kept under its Call-ID for the messages that follow, and the
# INVITE, which was received before there was anything to file it under, is copied. The first call to use a Call-ID keeps it.
route[I3_START] {
	if ($ci == $null || $var(i3c) == "" || $var(i3i) == "") {
		return;
	}
	if ($sht(i3call=>$ci) == $null || $(sht(i3call=>$ci){s.select,0, }) == $ft) {
		$sht(i3call=>$ci) = $ft + " " + $var(i3c) + " " + $var(i3i);
		route(I3_COPY_IN);
	}
}

# route[I3_RX]: a message received for a call that is kept.
route[I3_RX] {
	if ($ci == $null || $rm == "KDMQ" || $sht(i3call=>$ci) == $null) {
		return;
	}
	route(I3_COPY_IN);
}

route[I3_COPY_IN] {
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
	$var(i3dir) = "in";
	$var(i3len) = $ml;
	route(I3_SEND);
}

# route[I3_TX]: a message about to be sent, as it will be.
route[I3_TX] {
	if ($ci == $null || $rm == "KDMQ" || $sht(i3call=>$ci) == $null) {
		return;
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
	$var(i3dir) = "out";
	$var(i3len) = $(snd(buf){s.len});
	route(I3_SEND);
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
`)
	// the mark is made here and only here, from the identifiers the script settled on and the Call-ID the parser read, which comes last
	fmt.Fprintf(&b, `
route[I3_SEND] {
	$var(i3v) = $sht(i3call=>$ci);
	$var(i3k) = "" + $ci + "|" + $Ts;
	$var(i3n) = $shtinc(i3rate=>$var(i3k));
	if ($var(i3n) > %d || $var(i3len) > %d) {
		$var(sk) = "i3_dropped";
		route(STAT_INC);
		return;
	}
	$var(i3corr) = "i3|" + $var(i3dir) + "|" + $(var(i3v){s.select,1, }) + "|" + $(var(i3v){s.select,2, }) + "|" + $ci;
	if ($var(i3dir) == "in") {
		$var(i3r) = sip_trace_msg("$mb", "$var(i3from)", "$var(i3to)", "sip:127.0.0.1:%d;transport=udp", "$var(i3corr)");
	} else {
		$var(i3r) = sip_trace_msg("$snd(buf)", "$var(i3from)", "$var(i3to)", "sip:127.0.0.1:%d;transport=udp", "$var(i3corr)");
	}
	$var(sk) = "i3_copied";
	if ($var(i3r) < 0) {
		$var(sk) = "i3_dropped";
	}
	route(STAT_INC);
}`, i3MaxPPS, i3MaxCopy, config.I3Port, config.I3Port)
	return b.String()
}
