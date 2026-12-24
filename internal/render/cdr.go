// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// The call detail records (docs/CDR.md). When a call ends, or is refused, the script writes one value into the table cdrq under the call's identifier; the CDR
// service (osbc-cdr) reads the table through the control socket, writes the values to disk and only then removes them. The table is a queue that lives in the
// signalling service's memory, so a record is never lost to a service that is down for a while (it waits cdrQueueLife seconds), and the script never waits for a disk.
//
// A header can hold anything, so no text from the network is ever written as itself: every free text field is cut to a length and written as hexadecimal (route
// CDR_HEX*), and the parser (internal/cdr) takes the value apart by its spaces alone. What is not hexadecimal is a number, an address of the packet, a name
// from the configuration or a word of this file.
const (
	cdrQueueLife = 120 // seconds a record waits in the queue for the service
	cdrCapTrust  = 250 // records a second of calls that were admitted (they reached a trunk or have a dialog)
	cdrCapPre    = 25  // records a second of calls refused before their dialog to a source that is trusted
	cdrCapStrang = 10  // records a second of refused calls from sources that are not trusted: a flood cannot fill the store
	cdrCapMaint  = 50  // records a second of calls refused while the SBC is quiesced (from sources that are trusted): a planned quiesce is not a loss
	cdrDoneCell  = 140 // bytes of shared memory for an entry of the table of the calls that have a record (the key, the cell and the allocator's header)

	cdrCapText   = 64  // source bytes of a number, name or reason in a record (hexadecimal in the value: twice as many characters)
	cdrCapDU     = 96  // source bytes of the URI a call was sent to
	cdrCapCallID = 128 // source bytes of the Call-ID
	// the longest value of the queue in bytes: the numbers, the words and the hexadecimal fields (two characters for each source byte: the reason, the destination,
	// the Call-ID, and the calling, asserted, called, dialled, ingress, egress and node names), the spaces and the key
	cdrMaxEntry = 60 + 2*cdrCapText + 8 + 17 + 8 + 45 + 5 + 4 + 1 + 24 + 2*cdrCapDU + 2*cdrCapCallID + 2*cdrCapText*7 + 24 + 64
)

// cdrPlan is the budgets of the records and the life of a value in the queue for a size of shared memory.
type cdrPlan struct {
	Life                      int // seconds a value waits in the queue
	Trust, Pre, Strang, Maint int // records a second of each class
}

// cdrPlanFor derives the budgets from the shared memory (shmMB) of the signalling service, which the queue and the table of the calls that have a record share with
// everything else: at the worst (every value as long as it can be, the whole budget used, for the whole life of a value) they are a quarter of it. With 1 GB or more the
// budgets are the whole of cdrCap*; with less they are cut in the same proportions, and below 128 MB a value waits 60 seconds and not 120.
func cdrPlanFor(shmMB, earlySec int) cdrPlan {
	p := cdrPlan{Life: cdrQueueLife, Trust: cdrCapTrust, Pre: cdrCapPre, Strang: cdrCapStrang, Maint: cdrCapMaint}
	if shmMB < 128 {
		p.Life = 60
	}
	perRecord := p.Life*(cdrMaxEntry+160) + (earlySec+120)*cdrDoneCell
	rate := shmMB << 20 / 4 / perRecord
	full := cdrCapTrust + cdrCapPre + cdrCapStrang + cdrCapMaint
	if rate >= full {
		return p
	}
	cut := func(c int) int { return max(1, c*rate/full) }
	p.Trust, p.Pre, p.Strang, p.Maint = cut(cdrCapTrust), cut(cdrCapPre), cut(cdrCapStrang), cut(cdrCapMaint)
	return p
}

// cdrKept is the rows of cdrl that a call has in its variables too. The end of a call can do without them (route[CDR_END] reads the variables); with them the table is after a
// restart what it was before.
var cdrKept = []keepcalls.VarRow{{Table: "cdrl", Before: "p", Var: "cdr_p"}, {Table: "cdrl", Before: "s", Var: "cdr_x"}}

// cdrHead is the tables of the records.
func cdrHead(earlySec, slotAfter int, plan cdrPlan) string {
	var b strings.Builder
	b.WriteString("# The call detail records (docs/CDR.md): the queue the CDR service reads, the calls that already have theirs, the rate of records, and what a call that is\n")
	b.WriteString("# answered keeps for its record (not replicated: the dialog's variables are, and a node that takes a call over rebuilds it from them).\n")
	// the queue is cdr.Shards small tables (a dump of the control socket must fit one reply); a table of 2048 slots costs a few tens of KB
	for _, t := range cdr.QueueTables() {
		fmt.Fprintf(&b, "modparam(\"htable\", \"htable\", \"%s=>size=11;autoexpire=%d;\")\n", t, plan.Life)
	}
	fmt.Fprintf(&b, "modparam(\"htable\", \"htable\", \"cdrdone=>size=12;autoexpire=%d;\")\n", earlySec+120)
	b.WriteString("modparam(\"htable\", \"htable\", \"cdrrate=>size=8;autoexpire=3;\")\n")
	fmt.Fprintf(&b, "modparam(\"htable\", \"htable\", \"cdrl=>size=14;autoexpire=%d;%s\")", slotAfter, keepTable("cdrl"))
	return b.String()
}

// cdrCapSet is the lines that set $var(cdr_cap), the budget of the class in $var(cdr_class), indented by ind.
func cdrCapSet(ind string, p cdrPlan) string {
	return fmt.Sprintf("%[1]s$var(cdr_cap) = %[2]d;\n%[1]sif ($var(cdr_class) == \"p\") {\n%[1]s\t$var(cdr_cap) = %[3]d;\n%[1]s}\n%[1]sif ($var(cdr_class) == \"u\") {\n%[1]s\t$var(cdr_cap) = %[4]d;\n%[1]s}\n%[1]sif ($var(cdr_class) == \"m\") {\n%[1]s\t$var(cdr_cap) = %[5]d;\n%[1]s}\n", ind, p.Trust, p.Pre, p.Strang, p.Maint)
}

// cdrShardPut is the lines that put $var(cdr_val) into the table of the queue that the first character of the identifier names (an identifier is hexadecimal; any
// other character goes to the first table).
func cdrShardPut() string {
	var b strings.Builder
	for i, t := range cdr.QueueTables() {
		kw := "\t} else if"
		if i == 0 {
			kw = "\tif"
		}
		fmt.Fprintf(&b, "%s ($var(cdr_sh) == \"%c\") {\n\t\t$sht(%s=>$var(cdr_id)) = $var(cdr_val);\n", kw, t[len(t)-1], t)
	}
	b.WriteString("\t} else {\n\t\t$sht(cdrq0=>$var(cdr_id)) = $var(cdr_val);\n\t}\n")
	return b.String()
}

// cdrNode is the name this node puts in its records.
func cdrNode(c config.Config) string {
	if c.HA != nil {
		return fmt.Sprintf("node%d", c.HA.NodeID)
	}
	return "single"
}

// privateHost says whether a trunk's host is an address literal that is not routable on the internet (RFC 1918, unique local, loopback, link local).
func privateHost(h string) bool {
	ip := net.ParseIP(config.CanonicalHost(h))
	return ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast())
}

// cdrRoutes is the routes of the records. maxCall is the longest an answered call lasts (seconds); numbers are the numbers that are emergency numbers when dialled.
func cdrRoutes(c config.Config, maxCall int, numbers []string, preempt bool, plan cdrPlan) string {
	var b strings.Builder
	b.WriteString(`
# ---- Call detail records (docs/CDR.md) ----

# route[CDR_ENTRY]: first thing for every request. The marks of the initial INVITE: variables of a worker outlive the message, so each is set here.
route[CDR_ENTRY] {
	$var(cdr_dlg) = 0;
	$var(cdr_tid) = "";
	$var(cdr_emk) = "-";
	$var(cdr_oru) = "";
	$var(cdr_t0) = $Ts;
	$var(cdr_maint) = 0;
	$var(trunkid) = "";
	if (is_method("INVITE") && !has_totag()) {
		route(CDR_RUSER);
		$var(cdr_oru) = $var(cdr_u);
	}
}

# route[CDR_RUSER]: the number called in $var(cdr_u): the user of a sip, sips or tel Request-URI, and the whole of any other (of a tel URI with an @ too: Kamailio dials what follows it). It is read as text: $rU parses the URI,
# and Kamailio logs an ERROR for one that cannot be parsed, here before any limit (a banned address too would write a line with every packet).
# For the same reason there is no re.subst here: it logs an ERROR for a text over 8 kB.
route[CDR_RUSER] {
	$var(cdr_u) = $ru;
	if ($var(cdr_u) =~ "^sips?:[^@:]+(:[^@]*)?@") {
		$var(cdr_u) = $(ru{s.select,0,@}{s.select,1,:});
	} else if ($var(cdr_u) =~ "^tel:[^;@][^@]*$") {
		$var(cdr_u) = $(ru{s.select,0,;}{s.select,1,:});
	}
}

# route[CDR_HEX64], route[CDR_HEX96], route[CDR_HEX128]: the text of $var(cdr_s), cut to 64, 96 or 128 bytes and in hexadecimal, in $var(cdr_hx); "-" for none.
`)
	for _, n := range []int{cdrCapText, cdrCapDU, cdrCapCallID} {
		fmt.Fprintf(&b, `route[CDR_HEX%[1]d] {
	$var(cdr_hx) = "-";
	if ($var(cdr_s) == $null || $var(cdr_s) == "") {
		return;
	}
	if ($(var(cdr_s){s.len}) > %[1]d) {
		$var(cdr_s) = $(var(cdr_s){s.substr,0,%[1]d});
	}
	$var(cdr_hx) = $(var(cdr_s){s.encode.hexa});
}
`, n)
	}
	// the trunk the packet came from, by the addresses the configuration gives the trunks
	b.WriteString("\n# route[CDR_SRC]: $var(cdr_ing) names the trunk the packet's source is an address of (\"\" for none).\nroute[CDR_SRC] {\n\t$var(cdr_ing) = \"\";\n")
	for _, t := range sortedTrunks(c) {
		for _, ip := range sourcesOf(t) {
			fmt.Fprintf(&b, "\tif ($si == \"%s\") {\n\t\t$var(cdr_ing) = \"%s\";\n\t}\n", ip, t.Name)
		}
	}
	b.WriteString("}\n")
	b.WriteString(`
# route[CDR_DIR]: $var(cdr_dir) = inbound (the source is an address of a trunk), unknown (not a trunk, and no trunk to go to: a call refused before routing), internal (neither the source nor the trunk the call goes to is a public address), or outbound.
route[CDR_DIR] {
	$var(cdr_dir) = "outbound";
	if ($var(cdr_ing) != "") {
		$var(cdr_dir) = "inbound";
		return;
	}
	if ($var(cdr_tid) == "") {
		$var(cdr_dir) = "unknown";
		return;
	}
	$var(cdr_priv) = 0;
`)
	for _, t := range sortedTrunks(c) {
		if privateHost(t.Host) {
			fmt.Fprintf(&b, "\tif ($var(cdr_tid) == \"%s\") {\n\t\t$var(cdr_priv) = 1;\n\t}\n", t.Name)
		}
	}
	b.WriteString(`	if ($var(cdr_priv) == 1 && $si =~ "^(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|127[.]|169[.]254[.]|::1$|[fF][cdCD][0-9a-fA-F][0-9a-fA-F]:|[fF][eE]80:)") {
		$var(cdr_dir) = "internal";
	}
}

# route[CDR_HEAD]: what is known of the call when its INVITE is read, in $var(cdr_h): the Call-ID, the calling number, the asserted identity, the number called and the
# number as it was dialled, the emergency marker, the direction, the source (address, port, transport) and the ingress trunk; and the call's identifier in $var(cdr_id).
route[CDR_HEAD] {
	route(CDR_SRC);
	route(CDR_DIR);
	$var(cdr_k) = $ci;
	if ($var(cdr_k) == $null || $var(cdr_k) == "") {
		$var(cdr_k) = "(none)";
	}
	$var(cdr_s) = $var(cdr_k);
	route(CDR_HEX128);
	$var(cdr_h) = $var(cdr_hx);
	$var(cdr_s) = $fU;
	route(CDR_HEX64);
	$var(cdr_h) = $var(cdr_h) + "|" + $var(cdr_hx);
	$var(cdr_s) = "";
	if ($hdrc(P-Asserted-Identity) > 0) {
		$var(cdr_s) = $(hdr(P-Asserted-Identity){re.subst,/^[^<]*<?(sips?:|tel:)([^@>;]*).*$/\2/});
	}
	route(CDR_HEX64);
	$var(cdr_h) = $var(cdr_h) + "|" + $var(cdr_hx);
	route(CDR_RUSER);
	$var(cdr_s) = $var(cdr_u);
	route(CDR_HEX64);
	$var(cdr_h) = $var(cdr_h) + "|" + $var(cdr_hx);
	$var(cdr_s) = $var(cdr_oru);
	route(CDR_HEX64);
	$var(cdr_h) = $var(cdr_h) + "|" + $var(cdr_hx);
	$var(cdr_em) = "-";
	if (isflagset(2)) {
		$var(cdr_em) = "uri";
		if ($var(cdr_emk) != "-") {
			$var(cdr_em) = $var(cdr_emk);
		}
	}
`)
	for _, n := range numbers {
		fmt.Fprintf(&b, "\tif ($var(cdr_em) == \"-\" && $var(cdr_oru) == \"%s\") {\n\t\t$var(cdr_em) = \"number\";\n\t}\n", n)
	}
	b.WriteString(`	$var(cdr_h) = $var(cdr_h) + "|" + $var(cdr_em) + "|" + $var(cdr_dir) + "|" + $si + "|" + $sp + "|" + $pr;
	$var(cdr_s) = $var(cdr_ing);
	route(CDR_HEX64);
	$var(cdr_h) = $var(cdr_h) + "|" + $var(cdr_hx);
	route(CDR_ID);
}

# route[CDR_ID]: the call's identifier in $var(cdr_id): the Call-ID, the From tag, the CSeq and the branch of the INVITE, as a digest.
route[CDR_ID] {
	$var(cdr_k) = $ci + "|" + $ft + "|" + $cs + "|" + $via0(branch);
	$var(cdr_id) = $(var(cdr_k){s.md5}{s.substr,0,24});
}

# route[CDR_SFX]: the end of a record, in $var(cdr_sfx): from the head ($var(cdr_h)) and what the call went to: the URI sent to ($var(cdr_du)), the egress trunk
# ($var(cdr_out)), whether it is recorded ($var(cdr_rec), 0 or 1).
route[CDR_SFX] {
	$var(cdr_s) = $var(cdr_du);
	route(CDR_HEX96);
	$var(cdr_dh) = $var(cdr_hx);
	$var(cdr_s) = $var(cdr_out);
	route(CDR_HEX64);
	$var(cdr_oh) = $var(cdr_hx);
	$var(cdr_s) = "` + cdrNode(c) + `";
	route(CDR_HEX64);
	$var(cdr_nh) = $var(cdr_hx);
	$var(cdr_sfx) = $(var(cdr_h){s.select,6,|}) + " " + $(var(cdr_h){s.select,7,|}) + " " + $(var(cdr_h){s.select,8,|}) + " " + $(var(cdr_h){s.select,9,|}) + " " + $var(cdr_dh) + " " + $(var(cdr_h){s.select,10,|}) + " " + $var(cdr_oh) + " " + $(var(cdr_h){s.select,0,|}) + " " + $(var(cdr_h){s.select,1,|}) + " " + $(var(cdr_h){s.select,2,|}) + " " + $(var(cdr_h){s.select,3,|}) + " " + $(var(cdr_h){s.select,4,|}) + " " + $(var(cdr_h){s.select,5,|}) + " " + $var(cdr_rec) + " " + $var(cdr_nh);
}

# route[CDR_PUT]: $var(cdr_val) goes into the queue under $var(cdr_id), once for a call, and not over the rate of its class ($var(cdr_class): t admitted, p refused before its dialog to a trusted source, u refused to one that is not trusted). The once-only mark is set only for a record that is queued, so a flood over its budget adds nothing to memory.
route[CDR_PUT] {
	sht_lock("cdrdone=>$var(cdr_id)");
	if ($sht(cdrdone=>$var(cdr_id)) != $null) {
		sht_unlock("cdrdone=>$var(cdr_id)");
		return;
	}
	$var(cdr_rk) = $var(cdr_class) + ":" + $Ts;
	sht_lock("cdrrate=>$var(cdr_rk)");
	if ($sht(cdrrate=>$var(cdr_rk)) == $null) {
		$sht(cdrrate=>$var(cdr_rk)) = 0;
	}
	$var(cdr_n) = $shtinc(cdrrate=>$var(cdr_rk));
	sht_unlock("cdrrate=>$var(cdr_rk)");
`)
	b.WriteString(cdrCapSet("\t", plan))
	b.WriteString(`	if ($var(cdr_n) > $var(cdr_cap)) {
		sht_unlock("cdrdone=>$var(cdr_id)");
		$var(sk) = "cdr_dropped";
		route(STAT_INC);
		return;
	}
	$sht(cdrdone=>$var(cdr_id)) = 1;
	sht_unlock("cdrdone=>$var(cdr_id)");
	$var(cdr_sh) = $(var(cdr_id){s.substr,0,1});
`)
	b.WriteString(cdrShardPut())
	b.WriteString(`	$var(sk) = "cdr_queued";
	route(STAT_INC);
}

# route[CDR_START]: the call has its dialog: what the record needs of the INVITE is kept with it.
route[CDR_START] {
	$var(cdr_tid) = $var(trunkid);
	route(CDR_HEAD);
	$dlg_var(cdr_id) = $var(cdr_id);
	$dlg_var(cdr_t0) = $var(cdr_t0);
	$dlg_var(cdr_h) = $var(cdr_h);
	$var(cdr_dlg) = 1;
}

# route[CDR_OVER]: $var(cdr_over) = 1 when the budget of the class of $var(cdr_class) is spent for this second, so that a record that would be dropped is not built (the count is
# made by route[CDR_PUT]; this only reads it).
route[CDR_OVER] {
	$var(cdr_over) = 0;
	$var(cdr_rk) = $var(cdr_class) + ":" + $Ts;
	$var(cdr_n) = $sht(cdrrate=>$var(cdr_rk));
`)
	b.WriteString(cdrCapSet("\t", plan))
	b.WriteString(`	if ($var(cdr_n) != $null && $var(cdr_n) >= $var(cdr_cap)) {
		$var(cdr_over) = 1;
		# an INVITE sent again, of a refusal that has its record: nothing is lost, and nothing is counted
		route(CDR_ID);
		if ($sht(cdrdone=>$var(cdr_id)) != $null) {
			$var(cdr_over) = 2;
		}
	}
}

# route[CDR_SL]: before an answer the SBC itself gives to an INVITE that starts a call (sl_send_reply): $var(cdr_c) is its status, $var(cdr_r) its reason. A refusal
# is a record: the call that did not happen is the one an operator is asked about. Called for every sl_send_reply; only an initial INVITE and a final answer count.
route[CDR_SL] {
	if (!is_method("INVITE") || has_totag() || !($var(cdr_c) =~ "^[3-6][0-9][0-9]$")) {
		return;
	}
	$var(cdr_cause) = "refused";
	if ($var(cdr_c) == "487") {
		$var(cdr_cause) = "cancel";
	}
	$var(cdr_class) = "t";
	if ($var(cdr_dlg) == 1) {
		$var(cdr_id) = $dlg_var(cdr_id);
		$var(cdr_t0) = $dlg_var(cdr_t0);
		$var(cdr_h) = $dlg_var(cdr_h);
		$var(cdr_tr) = "-";
		$var(cdr_du) = $dlg_var(to_trunk);
		$var(cdr_out) = $dlg_var(trunk_id);
		$var(cdr_rec) = 0;
		if ($dlg_var(rec) == "1") {
			$var(cdr_rec) = 1;
		}
	} else {
		$var(cdr_class) = "p";
		route(SRC_TRUSTED);
		if ($var(trusted) != 1) {
			$var(cdr_class) = "u";
		} else if ($var(cdr_maint) == 1) {
			$var(cdr_class) = "m";
		}
		route(CDR_OVER);
		if ($var(cdr_over) > 0) {
			if ($var(cdr_over) == 1) {
				$var(sk) = "cdr_dropped";
				route(STAT_INC);
			}
			return;
		}
		$var(cdr_tid) = $var(trunkid);
		route(CDR_HEAD);
		$var(cdr_tr) = "-";
		$var(cdr_du) = "";
		$var(cdr_out) = $var(trunkid);
		$var(cdr_rec) = 0;
	}
	route(CDR_UNANSWERED);
}

# route[CDR_UNANSWERED]: the record of a call that was not answered: $var(cdr_id), $var(cdr_t0), $var(cdr_tr) (or "-"), $var(cdr_h), $var(cdr_cause), $var(cdr_c) and
# $var(cdr_r) (the status and its reason), $var(cdr_du), $var(cdr_out), $var(cdr_rec).
route[CDR_UNANSWERED] {
	route(CDR_SFX);
	$var(cdr_s) = $var(cdr_r);
	route(CDR_HEX64);
	$var(cdr_val) = "v1 " + $var(cdr_id) + " " + $var(cdr_t0) + " " + $var(cdr_tr) + " - " + $Ts + " " + $var(cdr_c) + " " + $var(cdr_hx) + " " + $var(cdr_cause) + " " + $var(cdr_sfx);
	route(CDR_PUT);
}

# route[CDR_RING]: a reply of the trunk that says the call rings (not 100): the first one is the ring time.
route[CDR_RING] {
	if ($dlg_var(cdr_id) != $null && $dlg_var(cdr_tr) == $null) {
		$dlg_var(cdr_tr) = "" + $Ts;
	}
}

# route[CDR_FAILSET]: in the failure route, when no other address takes the call: how it failed, for the record of the dialog's failure.
route[CDR_FAILSET] {
	if ($dlg_var(cdr_id) == $null) {
		return;
	}
	if (t_is_canceled()) {
		$dlg_var(cdr_fc) = "cancel";
		$dlg_var(cdr_st) = "487";
		$dlg_var(cdr_rs) = "Request Terminated";
		return;
	}
	$var(cdr_c) = "" + $T_reply_code;
	if (!($var(cdr_c) =~ "^[3-6][0-9][0-9]$")) {
		$var(cdr_c) = "408";
	}
	$dlg_var(cdr_fc) = "failed";
	$dlg_var(cdr_st) = $var(cdr_c);
	$dlg_var(cdr_rs) = $(T_rpl($rr){s.substr,0,64});
}

# route[CDR_FAIL]: the dialog failed (it was never answered): the record of a call that went to a trunk and was refused, cancelled, or did not answer.
route[CDR_FAIL] {
	if ($dlg_var(cdr_id) == $null) {
		return;
	}
	$var(cdr_id) = $dlg_var(cdr_id);
	$var(cdr_t0) = $dlg_var(cdr_t0);
	$var(cdr_h) = $dlg_var(cdr_h);
	$var(cdr_tr) = "-";
	if ($dlg_var(cdr_tr) != $null) {
		$var(cdr_tr) = $dlg_var(cdr_tr);
	}
	$var(cdr_cause) = "failed";
	$var(cdr_c) = "408";
	$var(cdr_r) = "Request Timeout";
	if ($dlg_var(cdr_fc) != $null) {
		$var(cdr_cause) = $dlg_var(cdr_fc);
		$var(cdr_c) = $dlg_var(cdr_st);
		$var(cdr_r) = $dlg_var(cdr_rs);
	}
	$var(cdr_du) = $dlg_var(to_trunk);
	$var(cdr_out) = $dlg_var(trunk_id);
	$var(cdr_rec) = 0;
	if ($dlg_var(rec) == "1") {
		$var(cdr_rec) = 1;
	}
	$var(cdr_class) = "t";
	route(CDR_UNANSWERED);
}

# route[CDR_ANSWER]: the call is answered: what its record needs is settled now (it cannot change while the call stands), so it is kept in a table the end of
# the call reads wherever it is seen, even by the node that took the call over.
route[CDR_ANSWER] {
	if ($dlg_var(cdr_id) == $null) {
		return;
	}
	$var(cdr_h) = $dlg_var(cdr_h);
	$var(cdr_du) = $dlg_var(to_trunk);
	$var(cdr_out) = $dlg_var(trunk_id);
	$var(cdr_rec) = 0;
	if ($dlg_var(rec) == "1") {
		$var(cdr_rec) = 1;
	}
	route(CDR_SFX);
	$var(cdr_tr) = "-";
	if ($dlg_var(cdr_tr) != $null) {
		$var(cdr_tr) = $dlg_var(cdr_tr);
	}
	$var(cdr_pk) = "p" + $dlg_var(ckey);
	$var(cdr_sk) = "s" + $dlg_var(ckey);
	$dlg_var(cdr_p) = $dlg_var(cdr_id) + "|" + $dlg_var(cdr_t0) + "|" + $var(cdr_tr) + "|" + $Ts;
	$dlg_var(cdr_x) = $var(cdr_sfx);
	$sht(cdrl=>$var(cdr_pk)) = $dlg_var(cdr_p);
	$sht(cdrl=>$var(cdr_sk)) = $dlg_var(cdr_x);
}

# route[CDR_ENDCALL]: the SBC ends an answered call whose answer it refused (route[ENDCALL]): the end is of that kind.
route[CDR_ENDCALL] {
	$var(cdr_ek) = "e" + $dlg_var(ckey);
	$sht(cdrl=>$var(cdr_ek)) = 1;
}

# route[CDR_ANSEND]: an answered call ends. $var(cdr_ck) is the call's key (the digest of its Call-ID), $var(cdr_who) bye_caller or bye_callee when a party's BYE
# ended it and "" when the SBC did. Seen by the dialog's end, and by the BYE the SBC makes itself (Kamailio skips the first for some of those): the first writes.
route[CDR_ANSEND] {
	$var(cdr_pk) = "p" + $var(cdr_ck);
	$var(cdr_sk) = "s" + $var(cdr_ck);
	$var(cdr_ek) = "e" + $var(cdr_ck);
	$var(cdr_p) = $sht(cdrl=>$var(cdr_pk));
	if ($var(cdr_p) == $null) {
		return;
	}
	$var(cdr_sx) = $sht(cdrl=>$var(cdr_sk));
	$var(cdr_te) = $Ts;
	$var(cdr_cause) = $var(cdr_who);
	if ($var(cdr_cause) == "") {
		$var(cdr_cause) = "sys";
		$var(cdr_ta) = $(var(cdr_p){s.select,3,|}{s.int});
		$var(cdr_dur) = $var(cdr_te) - $var(cdr_ta);
`)
	fmt.Fprintf(&b, "\t\tif ($var(cdr_dur) >= %d) {\n\t\t\t$var(cdr_cause) = \"limit\";\n\t\t}\n", maxCall-2)
	if preempt {
		b.WriteString("\t\tif ($sht(pvm=>$var(cdr_ck)) != $null) {\n\t\t\t$var(cdr_cause) = \"preempt\";\n\t\t}\n")
	}
	b.WriteString(`		if ($sht(cdrl=>$var(cdr_ek)) != $null) {
			$var(cdr_cause) = "endcall";
		}
	}
	$var(cdr_id) = $(var(cdr_p){s.select,0,|});
	$var(cdr_class) = "t";
	$var(cdr_val) = "v1 " + $(var(cdr_p){s.select,0,|}) + " " + $(var(cdr_p){s.select,1,|}) + " " + $(var(cdr_p){s.select,2,|}) + " " + $(var(cdr_p){s.select,3,|}) + " " + $var(cdr_te) + " 200 4f4b " + $var(cdr_cause) + " " + $var(cdr_sx);
	route(CDR_PUT);
	$sht(cdrl=>$var(cdr_pk)) = $null;
	$sht(cdrl=>$var(cdr_sk)) = $null;
	$sht(cdrl=>$var(cdr_ek)) = $null;
}

# route[CDR_END]: in the event of the dialog's end: who ended it.
route[CDR_END] {
	$var(cdr_ck) = $dlg_var(ckey);
	if ($var(cdr_ck) == $null) {
		return;
	}
	$var(cdr_pk) = "p" + $var(cdr_ck);
	if ($sht(cdrl=>$var(cdr_pk)) == $null && $dlg_var(cdr_p) != $null) {
		$var(cdr_sk) = "s" + $var(cdr_ck);
		$sht(cdrl=>$var(cdr_pk)) = $dlg_var(cdr_p);
		$sht(cdrl=>$var(cdr_sk)) = $dlg_var(cdr_x);
	}
	$var(cdr_who) = "";
	if (is_method("BYE")) {
		$var(cdr_who) = "bye_callee";
		if ($ft == $dlg(from_tag)) {
			$var(cdr_who) = "bye_caller";
		}
	}
	route(CDR_ANSEND);
}

# route[CDR_LOCAL]: a BYE the SBC makes (the event of the dialog's end may not be run for it).
route[CDR_LOCAL] {
	if ($ci == $null) {
		return;
	}
	$var(cdr_ck) = $(ci{s.md5});
	$var(cdr_who) = "";
	route(CDR_ANSEND);
}
`)
	return b.String()
}

// slReply finds an answer the script gives itself, with its status and reason as text (they may name a variable).
var slReply = regexp.MustCompile(`(?m)^([ \t]*)sl_send_reply\("([^"\n]*)", "([^"\n]*)"\);$`)

// onePV is a pseudo-variable and nothing else: $var(name), $T_reply_code, $rs.
var onePV = regexp.MustCompile(`^\$[A-Za-z_]+(\([A-Za-z0-9_]+\))?$`)

// slError finds the answer the script lets Kamailio choose for an internal error.
var slError = regexp.MustCompile(`(?m)^([ \t]*)sl_reply_error\(\);$`)

// cdrRefusals puts the record of a refusal before every answer the script gives to a request (route[CDR_SL] takes only those of an initial INVITE).
func cdrRefusals(script string) string {
	script = slError.ReplaceAllString(script, "${1}$$var(cdr_c) = \"500\";\n${1}$$var(cdr_r) = \"Server Error\";\n${1}route(CDR_SL);\n${1}sl_reply_error();")
	return slReply.ReplaceAllStringFunc(script, func(m string) string {
		p := slReply.FindStringSubmatch(m)
		c, r := `"`+p[2]+`"`, `"`+p[3]+`"`
		// a status or a reason that is exactly one pseudo-variable is read from it; anything else (text, or text with variables in it) stays a string of the script
		if onePV.MatchString(p[2]) {
			c = `"" + ` + p[2]
		}
		if onePV.MatchString(p[3]) {
			r = p[3]
		}
		return fmt.Sprintf("%[1]s$var(cdr_c) = %[2]s;\n%[1]s$var(cdr_r) = %[3]s;\n%[1]sroute(CDR_SL);\n%[4]s", p[1], c, r, m)
	})
}

// CDRConfigFile is the generated name of the CDR service's configuration (installed as /etc/osbc-cdr/osbc.json, which the service reads again every half minute).
const CDRConfigFile = "osbc-cdr.json"

// cdrServiceConfig is what the CDR service is told of the section: the limits, with the defaults filled in.
func cdrServiceConfig(c config.Config) (string, error) {
	doc := struct {
		Enabled       bool   `json:"enabled"`
		RetentionDays int    `json:"retention_days"`
		MaxTotalMB    int    `json:"max_total_mb"`
		FileMB        int    `json:"file_mb"`
		Fsync         string `json:"fsync"`
	}{c.CDR.On(), c.CDR.Retention(), c.CDR.TotalMB(), c.CDR.FileSizeMB(), c.CDR.FsyncMode()}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}
