// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// Preemption. A trunk with preemption on (it has max_calls and the emergency class is configured) lets an emergency call that finds
// the trunk at max_calls end a regular call to make room. The emergency call goes on at once (it may take the count over max_calls until the
// victim's dialog has ended); it never waits for the place.
//
// Who may be ended: only regular calls to that trunk, from a registry kept for the trunk (table pv_N: the number of the call, in the order calls
// came, to 1 while it rings and 2 once it is answered). An emergency call is never put in the registry, and the kill checks the dialog's own flag once more.
// The newest call goes first, and a call still ringing before an answered one. A call that rings is cancelled toward the trunk (a plain CANCEL: tm builds it
// and the script has no hook on it, so it carries no Reason; tm sends it once the trunk has sent a provisional reply, and the trunk's 487 reaches the caller, who sees "Request Terminated"). An answered call is queued (table pvq) and a timer
// route (PREEMPT_TIMER, every 100 ms) sends the BYE to both legs with the Reason: the dialog must be loaded by dlg_get, which cannot be done in the route of the emergency INVITE
// without the dialog module taking the victim for the emergency call's own dialog. Reason (RFC 4411 section 5, RFC 3326): protocol "preemption",
// cause 3 "Generic Preemption" (cause 2 says a reserved resource was preempted: it is the case of a resource reservation made by RSVP, and a call limit is a policy, so the generic one);
// the text names nothing of the SBC.
//
// A registry entry whose call is over is left behind by some paths that end a call without a dialog event: the call slot (table calls) tells, so such an
// entry is dropped when it is chosen, and every table expires its entries. Nothing preempts when nothing is chosen: 503 "Emergency Call Failed" with Retry-After 1.
// Counters (stats): preempt_early, preempt_established (a victim was ended; the BYE is sent by the timer), preempt_failed (nothing could be preempted, the emergency call was refused).

const preemptReason = `Reason: preemption ;cause=3 ;text=\"Generic Preemption\"`

func preemptNumbers(c config.Config) []int {
	var ns []int
	for i, t := range cappedTrunks(c) {
		if t.Preemption && c.Emergency != nil {
			ns = append(ns, i+1)
		}
	}
	return ns
}

func preemptOn(c config.Config) bool { return len(preemptNumbers(c)) > 0 }

// preemptTables is the htable parameters of the registry.
func preemptTables(c config.Config, slotAfter int, dmq bool) string {
	if !preemptOn(c) {
		return ""
	}
	rep := ""
	if dmq {
		rep = "dmqreplicate=1;"
	}
	var b strings.Builder
	b.WriteString("# Preemption: the regular calls of each trunk that may be ended for an emergency call (pv_N), their details, the answered ones queued to be ended, and the BYEs that carry the Reason.\n")
	for _, n := range preemptNumbers(c) {
		fmt.Fprintf(&b, "modparam(\"htable\", \"htable\", \"pv_%d=>size=10;autoexpire=%d;%s%s\")\n", n, slotAfter, keepTable(keepcalls.PreemptList(n)), rep)
	}
	fmt.Fprintf(&b, "modparam(\"htable\", \"htable\", \"pvd=>size=12;autoexpire=%d;%s%s\")\n", slotAfter, keepTable(keepcalls.PreemptTable), rep)
	fmt.Fprintf(&b, "modparam(\"htable\", \"htable\", \"pvq=>size=6;autoexpire=%d;\")\n", slotAfter)
	b.WriteString("modparam(\"htable\", \"htable\", \"pvm=>size=8;autoexpire=30;\")\n")
	b.WriteString("modparam(\"htable\", \"htable\", \"pvseq=>size=2;\")\n")
	b.WriteString("modparam(\"htable\", \"htable\", \"pvlog=>size=4;autoexpire=60;\")\n")
	b.WriteString("modparam(\"rtimer\", \"timer\", \"name=preempt;interval=100000u;mode=1;\")\n")
	b.WriteString("modparam(\"rtimer\", \"exec\", \"timer=preempt;route=PREEMPT_TIMER;\")\n")
	return b.String()
}

// preemptSet is the statements, in a capped trunk's block of capSet, that register a regular call as a victim.
func preemptSet(c config.Config, t config.Trunk, n int) string {
	if !t.Preemption || c.Emergency == nil {
		return ""
	}
	// An emergency call from an eligible source, and a call to an emergency number from a trusted one (flag 5), is never registered; a call with a strong marker from a source that may not mark goes in the last-resort tier (3).
	return fmt.Sprintf("\t\tif (!isflagset(2) && !isflagset(5)) {\n\t\t\t$var(pvinit) = 1;\n\t\t\tif (isflagset(4)) {\n\t\t\t\t$var(pvinit) = 3;\n\t\t\t}\n\t\t\troute(PV_ADD_%d);\n\t\t}\n", n)
}

// preemptCheck is the statements, in an emergency call's branch of the cap check: a call with a strong marker notes that it needs room (route[PREEMPT_GATE] makes it, once the call is accepted); one with only a weak marker is refused as without preemption (weak).
func preemptCheck(n int, weak string) string {
	return fmt.Sprintf("\t\t\t\t\tif (isflagset(3)) {\n\t\t\t\t\t\t$var(pvneed) = %d;\n\t\t\t\t\t} else {\n%s\t\t\t\t\t}\n", n, weak)
}

// goesElsewhere is the condition on which a call refused by the trunk goes to another one, empty when no call does.
func goesElsewhere(c config.Config, t config.Trunk) string {
	const byLocation, byList = "$var(lostcall) == 1 && $var(ovf) == 0", "$var(rn1) =~ \".\""
	switch {
	case overflowTrunk(c, t) && leads(c, t.Name):
		return "(" + byLocation + ") || " + byList
	case overflowTrunk(c, t):
		return byLocation
	case leads(c, t.Name):
		return byList
	}
	return ""
}

// preemptOrOverflow is preemptCheck for a trunk that a call may move on from (elsewhere says which calls): such a call looks at the trunk's registry
// first (read only: nothing is taken), and with no regular call there to end it takes the refusal, which for such a trunk starts with the move (and
// leaves the route); a call with a weak marker is judged the same way, and any other call as in preemptCheck.
func preemptOrOverflow(n int, elsewhere, refusal string) string {
	return fmt.Sprintf("\t\t\t\t\t$var(pvany) = 1;\n\t\t\t\t\tif (%s) {\n\t\t\t\t\t\t$var(pvany) = 0;\n\t\t\t\t\t\tsht_iterator_start(\"pvpk\", \"pv_%d\");\n\t\t\t\t\t\tif (sht_iterator_next(\"pvpk\")) {\n\t\t\t\t\t\t\t$var(pvany) = 1;\n\t\t\t\t\t\t}\n\t\t\t\t\t\tsht_iterator_end(\"pvpk\");\n\t\t\t\t\t}\n\t\t\t\t\tif (isflagset(3) && $var(pvany) == 1) {\n\t\t\t\t\t\t$var(pvneed) = %d;\n\t\t\t\t\t} else {\n%s\t\t\t\t\t}\n", elsewhere, n, n, refusal)
}

// preemptRoutes is the routes of the preemption: for each trunk the registration and the choice of a victim, and the timer route.
func preemptRoutes(c config.Config) string {
	ns := preemptNumbers(c)
	trunkName := map[int]string{}
	for i, t := range cappedTrunks(c) {
		trunkName[i+1] = t.Name
	}
	if len(ns) == 0 {
		return ""
	}
	var b strings.Builder
	for _, n := range ns {
		fmt.Fprintf(&b, preemptTrunkTmpl, n, trunkName[n])
	}
	b.WriteString(preemptGate(c, ns))
	b.WriteString(preemptSeqInit(ns))
	b.WriteString(preemptTimerRoutes)
	return b.String()
}

// preemptTrunkTmpl is the routes of one trunk, N the number of its profile (all the verbs are the trunk's number).
const preemptTrunkTmpl = `
# Preemption of trunk %[1]d: register a regular call in the order the calls came (the caller registers no emergency call).
route[PV_ADD_%[1]d] {
	if ($(ci{s.len}) <= 255) {
		sht_lock("pvseq=>seq");
		if ($sht(pvseq=>seq) == $null) {
			route(PV_SEQINIT);
		}
		# A number that is in use (the counter is behind the copied list: a failback) is skipped; with none free in 64 tries the call is left out of the list.
		$var(pvok) = 0;
		$var(pvt) = 0;
		while ($var(pvt) < 64 && $var(pvok) == 0) {
			$var(pvt) = $var(pvt) + 1;
			$var(pvs) = $shtinc(pvseq=>seq);
			if ($var(pvs) > 2000000000) {
				$sht(pvseq=>seq) = 1;
				$var(pvs) = 1;
			}
			if ($sht(pv_%[1]d=>$var(pvs)) != $null) {
				route(PV_SEQINIT);
			} else {
				$var(pvok) = 1;
			}
		}
		# The number and its details are written before the counter is unlocked: another call that rewinds the counter (PV_SEQINIT) then finds the number in use.
		if ($var(pvok) == 1) {
			$var(pk) = "%[1]d_" + $var(pvs);
			$sht(pvd=>$var(pk)_c) = $ci;
			$sht(pvd=>$var(pk)_f) = $ft;
			$sht(pvd=>$var(pk)_q) = $cs;
			$sht(pvd=>$var(pk)_k) = $dlg_var(ckey);
			$sht(pv_%[1]d=>$var(pvs)) = $var(pvinit);
		}
		sht_unlock("pvseq=>seq");
		if ($var(pvok) == 0) {
			xlog("L_ERR", "no free number for the list of calls that may be ended: the call is left out of it\n");
			$var(sk) = "preempt_unregistered";
			route(STAT_INC);
			return;
		}
		if ($var(pvinit) == 3) {
			$dlg_var(pvl) = "1";
		}
		$dlg_var(pvn) = "%[1]d";
		$dlg_var(pvs) = $var(pvs);
	}
}

# Preemption of trunk %[1]d: $var(pvdone) = 1 when a regular call was ended to make room. The newest call that rings first (CANCEL), else the
# newest answered one (queued: the timer sends its BYE). A call that is already over, or taken by another worker, is passed over (at most 8 tries).
route[PREEMPT_%[1]d] {
	$var(pvdone) = 0;
	$var(pvtry) = 0;
	$var(pvmore) = 1;
	while ($var(pvmore) == 1 && $var(pvdone) == 0 && $var(pvtry) < 8) {
		$var(pvtry) = $var(pvtry) + 1;
		$var(be) = 0;
		$var(bx) = 0;
		$var(le) = 0;
		$var(lx) = 0;
		sht_iterator_start("pvit", "pv_%[1]d");
		while (sht_iterator_next("pvit")) {
			$var(kn) = $(shtitkey(pvit){s.int});
			$var(kv) = $shtitval(pvit);
			if ($var(kv) == 1) {
				if ($var(kn) > $var(be)) {
					$var(be) = $var(kn);
				}
			} else if ($var(kv) == 2) {
				if ($var(kn) > $var(bx)) {
					$var(bx) = $var(kn);
				}
			} else if ($var(kv) == 3) {
				if ($var(kn) > $var(le)) {
					$var(le) = $var(kn);
				}
			} else {
				if ($var(kn) > $var(lx)) {
					$var(lx) = $var(kn);
				}
			}
		}
		sht_iterator_end("pvit");
		# The ordinary tier first (a call that rings, then an answered one, the newest of each), the last-resort tier only when it is empty.
		$var(pvk) = 0;
		$var(pvearly) = 0;
		$var(pvlast) = 0;
		if ($var(be) > 0) {
			$var(pvk) = $var(be);
			$var(pvearly) = 1;
		} else if ($var(bx) > 0) {
			$var(pvk) = $var(bx);
		} else if ($var(le) > 0) {
			$var(pvk) = $var(le);
			$var(pvearly) = 1;
			$var(pvlast) = 1;
		} else if ($var(lx) > 0) {
			$var(pvk) = $var(lx);
			$var(pvlast) = 1;
		}
		if ($var(pvk) == 0) {
			$var(pvmore) = 0;
		} else {
			route(PV_CLAIM_%[1]d);
		}
	}
}

# Takes the victim $var(pvk) of trunk %[1]d (under the lock of its entry: one worker only), and ends it.
route[PV_CLAIM_%[1]d] {
	$var(pvgot) = 0;
	sht_lock("pv_%[1]d=>$var(pvk)");
	$var(pvv) = $sht(pv_%[1]d=>$var(pvk));
	if ($var(pvv) != $null) {
		# The state of the call is the one read here, under the lock: a call answered since the scan is ended as an answered call.
		$var(pvearly) = 0;
		$var(pvlast) = 0;
		if ($var(pvv) == 1 || $var(pvv) == 3) {
			$var(pvearly) = 1;
		}
		if ($var(pvv) == 3 || $var(pvv) == 4) {
			$var(pvlast) = 1;
		}
		$sht(pv_%[1]d=>$var(pvk)) = $null;
		$var(pvgot) = 1;
	}
	sht_unlock("pv_%[1]d=>$var(pvk)");
	if ($var(pvgot) == 0) {
		return;
	}
	$var(pk) = "%[1]d_" + $var(pvk);
	$var(qc) = $sht(pvd=>$var(pk)_c);
	$var(qq) = $sht(pvd=>$var(pk)_q);
	$var(qk) = $sht(pvd=>$var(pk)_k);
	# the call slot is held while the call lives: an entry whose slot is gone is a call that has ended
	if ($var(qk) == $null || $sht(calls=>$var(qk)) == $null) {
		route(PV_CLR);
		return;
	}
	if ($var(pvearly) == 1) {
		route(PV_CLR);
		if (t_cancel_callid("$var(qc)", "$var(qq)", 0)) {
			$var(sk) = "preempt_early";
			route(STAT_INC);
			$var(pvdone) = 1;
			route(PV_LASTRESORT_%[1]d);
			route(PV_LOG);
		}
		return;
	}
	$sht(pvq=>$var(pk)) = 1;
	$var(pvdone) = 1;
	route(PV_LASTRESORT_%[1]d);
	route(PV_LOG);
}

# A call of the last-resort tier was ended (the CANCEL went, or the BYE of an answered call is queued): count it, and say so at most once a minute for the trunk.
route[PV_LASTRESORT_%[1]d] {
	if ($var(pvlast) == 1) {
		$var(sk) = "preempt_lastresort";
		route(STAT_INC);
		if ($sht(pvlog=>lr%[1]d) == $null) {
			$sht(pvlog=>lr%[1]d) = 1;
			xlog("L_WARN", "trunk %[2]s: a call with an emergency marker from a source that may not mark was ended to make room (last resort)\n");
		}
	}
}
`

const preemptTimerRoutes = `
# Removes the details of the call $var(pk) from the registry.
route[PV_CLR] {
	$sht(pvd=>$var(pk)_c) = $null;
	$sht(pvd=>$var(pk)_f) = $null;
	$sht(pvd=>$var(pk)_t) = $null;
	$sht(pvd=>$var(pk)_q) = $null;
	$sht(pvd=>$var(pk)_k) = $null;
}

route[PV_LOG] {
	route(LOG_OK_T);
	if ($var(logok) == 1) {
		xlog("L_WARN", "an emergency call preempted a regular call\n");
	}
}

# Every 100 ms: ends the answered calls queued for preemption (BYE to both legs; the BYE carries the Reason, see event_route[tm:local-request]). At most 16 a pass.
route[PREEMPT_TIMER] {
	$var(pn) = 0;
	$var(pmore) = 1;
	while ($var(pmore) == 1 && $var(pn) < 16) {
		$var(pn) = $var(pn) + 1;
		$var(pk) = "";
		sht_iterator_start("pvqi", "pvq");
		if (sht_iterator_next("pvqi")) {
			$var(pk) = $shtitkey(pvqi);
		}
		sht_iterator_end("pvqi");
		if ($var(pk) == "") {
			$var(pmore) = 0;
		} else {
			$sht(pvq=>$var(pk)) = $null;
			route(PV_KILL);
		}
	}
}

route[PV_KILL] {
	$var(qc) = $sht(pvd=>$var(pk)_c);
	$var(qf) = $sht(pvd=>$var(pk)_f);
	$var(qt) = $sht(pvd=>$var(pk)_t);
	$var(qk) = $sht(pvd=>$var(pk)_k);
	route(PV_CLR);
	if ($var(qc) == $null || $var(qf) == $null || $var(qt) == $null || $var(qk) == $null) {
		xlog("L_ERR", "a call chosen for preemption could not be ended: its details are missing\n");
		return;
	}
	if (!dlg_get("$var(qc)", "$var(qf)", "$var(qt)")) {
		xlog("L_WARN", "a call chosen for preemption could not be ended: its dialog is gone\n");
		return;
	}
	# an emergency call is never ended, whatever the registry says
	if ($dlg_var(emergency) == "1") {
		return;
	}
	$sht(pvm=>$var(qk)) = 1;
	if (dlg_bye("all")) {
		$var(sk) = "preempt_established";
		route(STAT_INC);
	} else {
		xlog("L_ERR", "a call chosen for preemption could not be ended\n");
	}
}
`

// preemptStart is the statements of event_route[dialog:start] for a registered call: it is answered, so it is ended by a BYE now and not by a CANCEL.
// The answer's To tag is kept (dlg_get needs it). The entry is only changed while it exists: one that was taken meanwhile stays taken.
func preemptStart(c config.Config) string {
	var b strings.Builder
	b.WriteString("\tif ($dlg_var(pvn) != $null) {\n\t\t$var(pvs) = $dlg_var(pvs);\n\t\t$var(pk) = $dlg_var(pvn) + \"_\" + $var(pvs);\n\t\t$sht(pvd=>$var(pk)_t) = $tt;\n")
	for _, n := range preemptNumbers(c) {
		fmt.Fprintf(&b, "\t\tif ($dlg_var(pvn) == \"%[1]d\") {\n\t\t\tsht_lock(\"pv_%[1]d=>$var(pvs)\");\n\t\t\tif ($sht(pv_%[1]d=>$var(pvs)) == 1) {\n\t\t\t\t$sht(pv_%[1]d=>$var(pvs)) = 2;\n\t\t\t} else if ($sht(pv_%[1]d=>$var(pvs)) == 3) {\n\t\t\t\t$sht(pv_%[1]d=>$var(pvs)) = 4;\n\t\t\t}\n\t\t\tsht_unlock(\"pv_%[1]d=>$var(pvs)\");\n\t\t}\n", n)
	}
	b.WriteString("\t}")
	return b.String()
}

// preemptEnd is the statements, when a dialog ends or fails, that take its call out of the registry.
func preemptEnd(c config.Config) string {
	var b strings.Builder
	b.WriteString("\tif ($dlg_var(pvn) != $null) {\n\t\t$var(pvs) = $dlg_var(pvs);\n\t\t$var(pk) = $dlg_var(pvn) + \"_\" + $var(pvs);\n")
	for _, n := range preemptNumbers(c) {
		fmt.Fprintf(&b, "\t\tif ($dlg_var(pvn) == \"%[1]d\") {\n\t\t\t$sht(pv_%[1]d=>$var(pvs)) = $null;\n\t\t}\n", n)
	}
	b.WriteString("\t\troute(PV_CLR);\n\t}")
	return b.String()
}

// preemptGate is route[PREEMPT_GATE], run once the call is accepted (its slot is taken and its dialog made, so no refusal of the INVITE is left but
// this one, and a retransmission is absorbed by the slot): an emergency call that found a trunk at the cap ends a regular call, or frees its slot and is
// refused with 503 "Emergency Call Failed".
func preemptGate(c config.Config, ns []int) string {
	var b strings.Builder
	i3End := ""
	if c.I3Logging != nil {
		i3End = "\t\troute(I3_END);\n" // the refusal has no transaction: the call's record ends here (docs/I3-LOGGING.md)
	}
	b.WriteString("\n# Run once the call is accepted: an emergency call that needs room ends a call, or is refused.\nroute[PREEMPT_GATE] {\n\tif ($var(pvneed) == 0) {\n\t\treturn;\n\t}\n\t$var(pvdone) = 0;\n")
	for _, n := range ns {
		fmt.Fprintf(&b, "\tif ($var(pvneed) == %d) {\n\t\troute(PREEMPT_%d);\n\t}\n", n, n)
	}
	b.WriteString("\tif ($var(pvdone) == 0) {\n")
	// a call the MSRP relay holds is not moved: the session lets only the first trunk's addresses connect, and ends with the refusal
	noMSRP, endMSRP := "", ""
	if c.MSRP != nil {
		noMSRP = " && $dlg_var(msrp) != \"1\""
		endMSRP = "\t\t$var(msid) = $dlg_var(msrp_sid);\n\t\troute(MSRP_END);\n"
	}
	if overflowOn(c) {
		// Nobody could be ended (the look at the registry is not exact: an entry may be stale, or taken by another call meanwhile): a call routed by location goes to the
		// default trunk, with the media session it has, instead of being refused. The destination was set by the route; the send socket is the default trunk's.
		b.WriteString(gateMove(c, ns, "if ($dlg_var(lovf) == \"1\""+noMSRP+") {", "LOST_MOVE", "lost_overflow", ""))
	}
	if listFailover(c) {
		// the same for a call with destinations left in its rule's list: one after another, until one serves it
		b.WriteString(gateMove(c, ns, "while ($dlg_var(rn1) != $null"+noMSRP+") {", "ROUTE_MOVE", "route_failover", "$var(sockok) = 1;\n\t\t\t\t"))
	}
	// A call to an emergency number from a trusted source (flag 5) that nobody could make room for goes on over the cap: it is never refused.
	b.WriteString("\t\tif (isflagset(5)) {\n\t\t\t$var(sk) = \"cac_exceeded_emergency\";\n\t\t\troute(STAT_INC);\n\t\t\treturn;\n\t\t}\n")
	b.WriteString("\t\tif (isflagset(1)) {\n\t\t\trtpengine_delete();\n\t\t}\n" + endMSRP)
	b.WriteString("\t\t$var(sk) = \"cac_refused_emergency\";\n\t\troute(STAT_INC);\n\t\t$var(sk) = \"preempt_failed\";\n\t\troute(STAT_INC);\n")
	b.WriteString("\t\troute(LOG_OK_T);\n\t\tif ($var(logok) == 1) {\n\t\t\txlog(\"L_CRIT\", \"trunk $var(trunkid): emergency call refused, the cap is reached and none could be preempted\\n\");\n\t\t}\n")
	// The slot is freed last, after the answer: until then a retransmission is absorbed by it.
	b.WriteString("\t\tappend_to_reply(\"Retry-After: 1\\r\\n\");\n\t\tsl_send_reply(\"503\", \"Emergency Call Failed\");\n\t\t$sht(calls=>$var(ckey)) = $null;\n" + i3End + "\t\texit;\n\t}\n}\n")
	return b.String()
}

// preemptSeqInit is route[PV_SEQINIT]: with the counter empty (a restart, or a node that has just taken over from its peer, which copied the registry but not
// the counter) it starts from the highest number in the registries, under the counter's lock.
func preemptSeqInit(ns []int) string {
	var b strings.Builder
	b.WriteString("\n# The call counter was lost (restart, failover): start from the highest number of the copied registries. Called with the counter's lock held.\nroute[PV_SEQINIT] {\n\t$var(sm) = 0;\n")
	for _, n := range ns {
		fmt.Fprintf(&b, "\tsht_iterator_start(\"pvsi\", \"pv_%d\");\n\twhile (sht_iterator_next(\"pvsi\")) {\n\t\t$var(sn) = $(shtitkey(pvsi){s.int});\n\t\tif ($var(sn) > $var(sm)) {\n\t\t\t$var(sm) = $var(sn);\n\t\t}\n\t}\n\tsht_iterator_end(\"pvsi\");\n", n)
	}
	b.WriteString("\t$sht(pvseq=>seq) = $var(sm);\n}\n")
	return b.String()
}

// gateMove is the gate's last resort: the call is moved (route[move], which says so in $var(ovok)) and served where it went, with the counters of that
// move. open starts the block, and first is run for a moved call before its send socket is set.
func gateMove(c config.Config, ns []int, open, move, counter, first string) string {
	var b strings.Builder
	b.WriteString("\t\t" + open + "\n\t\t\t$var(ovgate) = 1;\n\t\t\troute(" + move + ");\n\t\t\t$var(ovgate) = 0;\n\t\t\tif ($var(ovok) == 1) {\n")
	if len(c.Listen.All()) > 1 {
		b.WriteString("\t\t\t\t" + first + "if ($dlg_var(tsock) != $null && $dlg_var(tsock) != \"\") {\n\t\t\t\t\tif (!set_send_socket(\"$dlg_var(tsock)\")) {\n\t\t\t\t\t\t$var(sockok) = 0;\n\t\t\t\t\t}\n\t\t\t\t}\n")
	}
	// the destination moved to may want a call ended too: once for each, and only for a call that can be sent (a call ended for a call that is then refused would be
	// ended for nothing). The move is counted here, and only for a call that is sent: when it was served, with or without a call ended; the failure when it was not
	// (a send socket that cannot be set included). Nothing to end: with a send socket that cannot be set it is counted unavailable and the gate returns, so that
	// the main route refuses the call as it does for any call whose socket cannot be set (nothing was due to be preempted: this is not this gate's refusal).
	b.WriteString("\t\t\t\tif ($var(pvneed) == 0) {\n\t\t\t\t\tif ($var(sockok) == 1) {\n\t\t\t\t\t\t$var(sk) = \"" + setupCounter(counter) + "\";\n\t\t\t\t\t} else {\n\t\t\t\t\t\t$var(sk) = \"" + counter + "_unavailable\";\n\t\t\t\t\t}\n\t\t\t\t\troute(STAT_INC);\n\t\t\t\t\treturn;\n\t\t\t\t}\n\t\t\t\tif ($var(sockok) == 1) {\n\t\t\t\t\t$var(pvdone) = 0;\n")
	for _, n := range ns {
		fmt.Fprintf(&b, "\t\t\t\t\tif ($var(pvneed) == %d) {\n\t\t\t\t\t\troute(PREEMPT_%d);\n\t\t\t\t\t}\n", n, n)
	}
	b.WriteString("\t\t\t\t\tif ($var(pvdone) == 1) {\n\t\t\t\t\t\t$var(sk) = \"" + setupCounter(counter) + "\";\n\t\t\t\t\t\troute(STAT_INC);\n\t\t\t\t\t\treturn;\n\t\t\t\t\t}\n\t\t\t\t}\n")
	b.WriteString("\t\t\t\t$var(sk) = \"" + counter + "_unavailable\";\n\t\t\t\troute(STAT_INC);\n\t\t\t}\n\t\t}\n")
	return b.String()
}

// setupCounter is the counter of a call that the gate's move served.
func setupCounter(counter string) string {
	if counter == "lost_overflow" {
		return "lost_overflow_setup"
	}
	return counter
}
