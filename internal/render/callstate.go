// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"strings"
)

// What is known of a call when it is answered (docs/HA-REPLICATION.md, "What a call is on the other node"). Kamailio copies the variables of a dialog to the other node of a pair when
// its INVITE goes out; what the script learns later (the trunk that took the call after the first one failed, the address a trunk known by its name answers from, the relay session of a
// late offer) stays on the node that learned it. So all of it is written once, at the answer, to one table, which is copied; a node that did not see the answer puts it into its copy of
// the dialog when it first handles something of the call.
//
// The entry has a second use, with or without a pair: it runs out capLead seconds before the longest call does, and its end is what sends the BYEs. The dialog module's own BYE at
// its timer (timeout_bye) is not used: on a pair it is not copied, so a node that took a call over would send none; the standby's copy of the timer may fire first, and tells the
// other node that the call is over, which then sends none either; and a node that lost the addresses would send BYEs from an address that is not its own.

// capLead is how long (seconds) before the cap on the length of a call its BYEs are sent: the dialog's own timer, at the cap, is what is left if they are not.
const capLead = 5

// haStatusPath is the file in which osbc-ha says which role this node has (cmd/osbc-ha).
const haStatusPath = "/run/osbc-ha/status.json"

// standbyRe finds in it that this node is the standby. The file says the role of the peer too: only the node's own is followed by its term.
const standbyRe = `"role": *"standby", *"term"`

// callVars is the variables of the dialog in an entry, in their order, after the three identifiers of the dialog. A new one goes at the end: an entry of a release that does not know it
// is read as if it had none.
var callVars = []string{"trunk_id", "trunk_dyn", "to_trunk", "trunk_ip", "tsock", "tloc", "tfam", "trealm", "msflags", "smode", "cflags", "codecs", "media", "m_tag", "pvn", "pvs"}

// callHex says whether the value of a variable is the far side's to choose: it is written in hexadecimal, so it cannot hold the separator.
func callHex(v string) bool { return v == "m_tag" }

// unusedCallVars is the variables that a configuration does not have.
func unusedCallVars(d mainData) map[string]bool {
	return map[string]bool{"tsock": !d.Multi, "tloc": !d.Multi, "tfam": !d.Multi, "trealm": !d.Realms, "pvn": !d.Preempt, "pvs": !d.Preempt}
}

// callHead is the tables: what is known of the calls that are up, the ones that reached the cap, and the ones the SBC ends for it.
func callHead(maxCall int, pair bool) string {
	copied := ""
	if pair {
		copied = "dmqreplicate=1;"
	}
	return fmt.Sprintf(`# What is known of a call when it is answered (route[UP_KEEP]), until the cap on its length is near; the calls that got there; and those that are ended for it.
modparam("htable", "htable", "up=>size=14;autoexpire=%d;%s")
modparam("htable", "htable", "capq=>size=6;autoexpire=60;")
modparam("htable", "htable", "capm=>size=6;autoexpire=30;")
modparam("rtimer", "timer", "name=longcalls;interval=1;mode=1;")
modparam("rtimer", "exec", "timer=longcalls;route=CAP_TIMER;")`, maxCall-capLead, copied)
}

// callRoutes is the routes of the table. tls: a trunk is reached over TLS, so a BYE needs its profile. unused: the variables that this configuration does not have (their places stay empty).
func callRoutes(pair, tls bool, unused map[string]bool) string {
	var b strings.Builder
	b.WriteString(`
# route[UP_KEEP]: the call is answered: what is known of it is written, for the other node and for the cap on its length.
route[UP_KEEP] {
	$var(upa) = "" + $dlg(callid);
	$var(upb) = "" + $dlg(from_tag);
	$var(upc) = "" + $tt;
	$var(upv) = $(var(upa){s.encode.hexa}) + "|" + $(var(upb){s.encode.hexa}) + "|" + $(var(upc){s.encode.hexa});
`)
	for _, v := range callVars {
		if unused[v] {
			b.WriteString("\t$var(upv) = $var(upv) + \"|\";\n")
			continue
		}
		if callHex(v) {
			fmt.Fprintf(&b, "\t$var(upa) = \"\" + $dlg_var(%s);\n\t$var(upv) = $var(upv) + \"|\" + $(var(upa){s.encode.hexa});\n", v)
			continue
		}
		fmt.Fprintf(&b, "\t$var(upa) = \"\" + $dlg_var(%s);\n\t$var(upv) = $var(upv) + \"|\" + $var(upa);\n", v)
	}
	b.WriteString(`	$sht(up=>$dlg_var(ckey)) = $var(upv);
	$dlg_var(upok) = "1";
}

# route[UP_LOAD]: a node that did not see the answer of this call takes what is known of it from the table, once. Without an entry (the node that answered is of a release that sends
# none, or failed at that moment) the dialog stays as it was copied.
route[UP_LOAD] {
	if ($dlg_var(upok) != $null || $dlg_var(ckey) == $null || $sht(up=>$dlg_var(ckey)) == $null) {
		return;
	}
	$var(upv) = $sht(up=>$dlg_var(ckey));
	route(UP_SET);
}

# route[UP_SET]: $var(upv), an entry of the table, is put into the dialog.
route[UP_SET] {
`)
	for i, v := range callVars {
		if unused[v] {
			continue
		}
		hexa := ""
		if callHex(v) {
			hexa = "{s.decode.hexa}"
		}
		fmt.Fprintf(&b, "\t$var(upa) = $(var(upv){s.select,%d,|}%s);\n\tif ($var(upa) =~ \".\") {\n\t\t$dlg_var(%s) = $var(upa);\n\t} else {\n\t\t$dlg_var(%s) = $null;\n\t}\n", i+3, hexa, v, v)
	}
	b.WriteString(`	$dlg_var(upok) = "1";
}

# A call is near the cap on its length. This runs while the table is locked: the call is only noted, and the timer below ends it.
event_route[htable:expired:up] {
	$var(upk) = $shtrecord(key);
	$sht(capq=>$var(upk)) = $shtrecord(value);
}

# route[CAP_TIMER]: every second, the calls that are near the cap on their length.
route[CAP_TIMER] {
	$var(capn) = 0;
	$var(capact) = -1;
	while ($var(capn) < 256) {
		$var(capn) = $var(capn) + 1;
		$var(upk) = "";
		sht_iterator_start("capi", "capq");
		if (sht_iterator_next("capi")) {
			$var(upk) = $shtitkey(capi);
			$var(upv) = $shtitval(capi);
		}
		sht_iterator_end("capi");
		if ($var(upk) == "") {
			return;
		}
		$sht(capq=>$var(upk)) = $null;
		route(CAP_CALL);
	}
}

# route[CAP_CALL]: the call $var(upk) is near the cap on its length: both ends are sent a BYE, by the node that has the addresses. An emergency call is not sent one: like before, the
# dialog's own timer drops it at the cap (docs/EMERGENCY.md).
route[CAP_CALL] {
	$var(upa) = $(var(upv){s.select,0,|}{s.decode.hexa});
	$var(upb) = $(var(upv){s.select,1,|}{s.decode.hexa});
	$var(upc) = $(var(upv){s.select,2,|}{s.decode.hexa});
	if (!dlg_get("$var(upa)", "$var(upb)", "$var(upc)")) {
		return;
	}
	# the table has no entry of the call any more: what the end of the dialog needs is put into the dialog now
	if ($dlg_var(upok) == $null) {
		route(UP_SET);
	}
`)
	if pair {
		fmt.Fprintf(&b, `	# the standby holds the call too, and leaves it to the node that has the addresses; a role that cannot be read does not stop the BYEs
	if ($var(capact) == -1) {
		$var(capact) = 1;
		$var(capha) = "";
		if (file_read("%s", "$var(capha)")) {
			if ($var(capha) =~ "%s") {
				$var(capact) = 0;
			}
		}
	}
	if ($var(capact) == 0) {
		return;
	}
`, haStatusPath, strings.ReplaceAll(standbyRe, `"`, `\"`))
	}
	b.WriteString(`	if ($dlg_var(urgent) == "1" || $dlg_var(emergency) == "1") {
		route(LOG_OK_G);
		if ($var(logok) == 1) {
			xlog("L_WARN", "an emergency call reaches the cap on the length of a call and will be dropped: raise max_call_seconds\n");
		}
		return;
	}
`)
	b.WriteString("\t$sht(capm=>$var(upk)) = 1;\n")
	if tls {
		b.WriteString("\troute(TLSCTX);\n")
	}
	b.WriteString(`	if (!dlg_bye("all")) {
		route(LOG_OK_R);
		if ($var(logok) == 1) {
			xlog("L_ERR", "a call that reached the cap on its length could not be ended\n");
		}
	}
}
`)
	return b.String()
}
