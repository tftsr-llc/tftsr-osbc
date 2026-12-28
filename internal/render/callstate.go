// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// What is known of a call when it is answered (docs/HA-REPLICATION.md, "What a call is on the other node"). Kamailio copies the variables of a dialog to the other node of a pair when
// its INVITE goes out; what the script learns later (the trunk that took the call after the first one failed, the address a trunk known by its name answers from, the relay session of a
// late offer) stays on the node that learned it. So all of it is written once, at the answer, to one table, which is copied; a node that did not see the answer puts it into its copy of
// the dialog when it first handles something of the call.
//
// No call is ended by its age, or by anything but a BYE and a person (owner decision, 2026-12-24). The entry stays as long as the call. What max_call_seconds says is
// the age at which a call is reported as long: the table age holds each answered call for that long, and when its entry runs out the call is put into the table longc,
// which the status of the signalling service publishes and the management service raises the alarm calls.long from. Nothing is done to the call.

// neverRingMS is the longest the transaction layer is given for an unanswered 911 call: about 74 hours, in milliseconds (owner decision, 2026-12-25).
// Kamailio turns milliseconds into ticks of 1/16 s in 32 bits (MS_TO_TICKS), so anything from 268,435,394 ms wraps round to a shorter time.
const neverRingMS = 268_000_000

// neverSeconds is the lifetime of what must last as long as a call (ten years): the dialog, its entries in the tables, the sessions of the media relay.
const neverSeconds = 315360000

// peerNameLife is how long (seconds) the address a peer's host name stood for is kept after the last call that gave it.
const peerNameLife = 30 * 86400

// callVars is the variables of the dialog in an entry, in their order, after the three identifiers of the dialog. A new one goes at the end: an entry of a release that does not know it
// is read as if it had none.
var callVars = []string{"trunk_id", "trunk_dyn", "to_trunk", "trunk_ip", "tsock", "tloc", "tfam", "trealm", "msflags", "smode", "cflags", "codecs", "media", "m_tag", "tsrc", "csrc"}

// callHex says whether the value of a variable is the far side's to choose: it is written in hexadecimal, so it cannot hold the separator.
func callHex(v string) bool { return v == "m_tag" }

// unusedCallVars is the variables that a configuration does not have.
func unusedCallVars(d mainData) map[string]bool {
	return map[string]bool{"tsock": !d.Multi, "tloc": !d.Multi, "tfam": !d.Multi, "trealm": !d.Realms, "tsrc": !d.MediaSrc, "csrc": !d.MediaSrc}
}

// callHead is the tables: what is known of the calls that are up, their ages, and the long ones.
func callHead(maxCall int, pair bool) string {
	copied := ""
	if pair {
		copied = "dmqreplicate=1;"
	}
	return fmt.Sprintf(`# What is known of a call when it is answered (route[UP_KEEP]), for as long as it lasts; the age of each, and those older than max_call_seconds (reported, never ended).
modparam("htable", "htable", "up=>size=14;%[3]s%[2]s")
modparam("htable", "htable", "age=>size=14;autoexpire=%[1]d;%[4]s%[2]s")
modparam("htable", "htable", "longc=>size=10;%[5]s")
# For the list of calls a person reads to end a dead one: when each was answered, its trunk and its Call-ID.
modparam("htable", "htable", "live=>size=12;%[6]s%[2]s")
modparam("htable", "htable", "src=>size=12;%[7]s%[2]s")`, maxCall, copied, keepTable(keepcalls.UpTable), keepTable(keepcalls.AgeTable), keepTable(keepcalls.LongTable),
		keepTable(keepcalls.LiveTable), keepTable(keepcalls.SourceTable))
}

// callRoutes is the routes of the table. unused: the variables that this configuration does not have (their places stay empty).
func callRoutes(unused map[string]bool) string {
	var b strings.Builder
	b.WriteString(`
# route[UP_KEEP]: the call is answered: what is known of it is written, for the other node, and its age starts.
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
	$sht(age=>$dlg_var(ckey)) = "" + $dlg(callid);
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

# A call has been up for max_call_seconds: it is noted for the alarm calls.long and goes on. Only a person or a BYE ends it.
event_route[htable:expired:age] {
	$sht(longc=>$shtrecord(key)) = $shtrecord(value);
	$var(longid) = "" + $shtrecord(value);
	route(LOG_OK_G);
	if ($var(logok) == 1) {
		xlog("L_WARN", "call $var(longid) has been up longer than max_call_seconds: it goes on\n");
	}
}
`)
	return b.String()
}
