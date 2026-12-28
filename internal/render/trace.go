// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/trace"
)

// The on-demand SIP trace (docs/TRACE.md). The service osbc-trace starts it by writing the table "trace" over the control socket (internal/trace, Arm) and takes the
// copies from the queue "trace". The hooks are always in the script, so that a trace needs no change of the configuration.
const traceKeepCall = trace.MaxMinutes*60 + 60 // seconds a caught Call-ID is known: longer than any trace

func traceHead() string {
	return fmt.Sprintf(`# The on-demand SIP trace (docs/TRACE.md): the filter of the trace that runs, the calls it caught, and the copies that wait for osbc-trace.
loadmodule "mqueue.so"
modparam("mqueue", "mqueue", "name=%s;size=%d;")
modparam("htable", "htable", "%s=>size=4;")
modparam("htable", "htable", "%s=>size=8;autoexpire=%d;")`, trace.Queue, trace.QueueSize, trace.Table, trace.CallTable, traceKeepCall)
}

// messageHooks are the event routes every message passes, received and sent, with what looks at it there. With LoST routing the first is written by the
// script itself, which calls the same routes.
func messageHooks(capture, i3, lost, dmq bool, dmqPort int) string {
	var b strings.Builder
	if !lost {
		b.WriteString("\n# Every message received passes here before the script handles it.\nevent_route[core:pre-routing] {\n")
		if dmq {
			fmt.Fprintf(&b, "\tif ($Rp == %d) {\n\t\treturn;\n\t}\n", dmqPort)
		}
		if capture {
			b.WriteString("\troute(CAPTURE_RX);\n")
		}
		if i3 {
			b.WriteString("\troute(I3_RX);\n")
		}
		b.WriteString("\troute(TRACE_RX);\n}\n")
	}
	b.WriteString("\n# Every message about to be sent passes here, as it will be.\nonsend_route {\n")
	if i3 {
		b.WriteString("\troute(I3_TX);\n")
	}
	if capture {
		b.WriteString("\troute(CAPTURE_TX);\n")
	}
	b.WriteString("\troute(TRACE_TX);\n}\n")
	// it runs once the answer is out, with the same view of what was sent as onsend_route
	b.WriteString("\n# An answer the script gave by itself (sl_send_reply), which does not pass onsend_route: the refusal of a call is in the trace too.\nevent_route[sl:local-response] {\n\troute(TRACE_TX);\n}\n")
	return b.String()
}

func traceRoutes(c config.Config, dmq bool) string {
	var b strings.Builder
	b.WriteString(`
# route[TRACE_RX]: a message received. No trace, no work: the entry holds the second the trace ends.
route[TRACE_RX] {
	if ($sht(trace=>until) == $null || $sht(trace=>until) <= $TV(s)) {
		return;
	}
	if (@NOCALL@) {
		return;
	}
	$var(tra) = $si;
	route(TRACE_MATCH);
	if ($var(trm) != 1) {
		return;
	}
	$var(trh) = $si;
	$var(trl) = $Ri;
	if ($var(trh) =~ ":") {
		$var(trh) = "[" + $var(trh) + "]";
	}
	if ($var(trl) =~ ":") {
		$var(trl) = "[" + $var(trl) + "]";
	}
	$var(trk) = "in|" + $pr + ":" + $var(trh) + ":" + $sp + "|" + $pr + ":" + $var(trl) + ":" + $Rp;
	route(TRACE_PUT);
}

# route[TRACE_TX]: a message about to be sent.
route[TRACE_TX] {
	if ($sht(trace=>until) == $null || $sht(trace=>until) <= $TV(s)) {
		return;
	}
	if (@NOCALL@) {
		return;
	}
	$var(tra) = $sndto(ip);
	route(TRACE_MATCH);
	if ($var(trm) != 1) {
		return;
	}
	$var(trp) = "udp";
	if ($sndto(proto) == 2) {
		$var(trp) = "tcp";
	}
	if ($sndto(proto) == 3) {
		$var(trp) = "tls";
	}
	$var(trh) = $sndto(ip);
	$var(trl) = $sndfrom(ip);
	if ($var(trh) =~ ":") {
		$var(trh) = "[" + $var(trh) + "]";
	}
	if ($var(trl) =~ ":") {
		$var(trl) = "[" + $var(trl) + "]";
	}
	$var(trk) = "out|" + $var(trp) + ":" + $var(trl) + ":" + $sndfrom(port) + "|" + $var(trp) + ":" + $var(trh) + ":" + $sndto(port);
	route(TRACE_PUT);
}

# route[TRACE_MATCH]: $var(trm) = 1 when the message is of the trace. A call is caught by its INVITE, and from then on known by its Call-ID; the mark holds the token
# of the trace, so that one of an earlier trace is not taken for this one's. $var(tra) is the address of the other side.
route[TRACE_MATCH] {
	$var(trm) = 0;
	if ($sht(trace=>kind) == "call_id") {
		if ($ci == $sht(trace=>value)) {
			$var(trm) = 1;
		}
		return;
	}
	$var(trc) = $(ci{s.md5});
	if ($sht(tracec=>$var(trc)) != $null && $sht(tracec=>$var(trc)) == $sht(trace=>token)) {
		$var(trm) = 1;
		return;
	}
	if ($rm != "INVITE" || $tt != $null || !is_request()) {
		return;
	}
	if ($sht(trace=>kind) == "trunk") {
		route(TRACE_TRUNK);
	}
	if ($sht(trace=>kind) == "number") {
		$var(trv) = $sht(trace=>value);
		$var(trd) = "" + $fU;
		route(TRACE_DIGITS);
		$var(trd) = "" + $tU;
		route(TRACE_DIGITS);
		$var(trd) = "" + $rU;
		route(TRACE_DIGITS);
	}
	if ($var(trm) != 1) {
		return;
	}
	if ($shtinc(trace=>calls) > ` + fmt.Sprint(trace.DefaultLimits.Calls) + `) {
		$var(trm) = 0;
		return;
	}
	$sht(tracec=>$var(trc)) = $sht(trace=>token);
}

# route[TRACE_DIGITS]: $var(trm) = 1 when the digits of $var(trd) end with those of $var(trv).
route[TRACE_DIGITS] {
	# the parameters of a user part (911;phone-context=+1) are not digits of the number
	if ($var(trd) =~ ";") {
		$var(trd) = $(var(trd){s.select,0,;});
	}
	$var(trd) = $(var(trd){s.numeric});
	$var(tro) = $(var(trd){s.len}) - $(var(trv){s.len});
	if ($var(tro) >= 0 && $(var(trd){s.substr,$var(tro),0}) == $var(trv)) {
		$var(trm) = 1;
	}
}

# route[TRACE_TRUNK]: $var(trm) = 1 when $var(tra) is an address of the trunk that is traced.
route[TRACE_TRUNK] {
`)
	for _, t := range sortedTrunks(c) {
		for _, cond := range trunkTests(c, t, source{addr: "$var(tra)"}) {
			fmt.Fprintf(&b, "\tif (%s && $sht(trace=>value) == \"%s\") {\n\t\t$var(trm) = 1;\n\t}\n", cond, t.Name)
		}
	}
	fmt.Fprintf(&b, `	return;
}

# route[TRACE_PUT]: the copy goes into the queue. What does not fit is counted: a call never waits for a trace. The look at the queue and the add are one step under a
# lock (two workers at the last place would otherwise push the oldest copy out, uncounted).
route[TRACE_PUT] {
	if ($ml > %d) {
		$var(trn) = $shtinc(trace=>long);
		return;
	}
	$var(trk) = "" + $sht(trace=>token) + "|" + $TV(Sn) + "|" + $var(trk) + "|" + $ci;
	$var(trf) = 0;
	sht_lock("tracec=>lock");
	if ($mq_size(trace) >= %d) {
		$var(trf) = 1;
	} else {
		if (!mq_add("trace", "$var(trk)", "$mb")) {
			$var(trf) = 1;
		}
	}
	sht_unlock("tracec=>lock");
	if ($var(trf) == 1) {
		$var(trn) = $shtinc(trace=>full);
	}
}
`, trace.DefaultLimits.Message, trace.QueueSize)
	noCall := "$ci == $null"
	if dmq {
		noCall += ` || $rm == "KDMQ"` // the messages between the nodes of a pair
	}
	return strings.ReplaceAll(b.String(), "@NOCALL@", noCall)
}
