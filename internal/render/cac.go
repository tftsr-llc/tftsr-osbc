// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"sort"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// Call admission control, first slice: a trunk may cap the calls held to it at once (max_calls), and keep part of that for emergency
// calls (emergency_reserved). The count is a dialog profile, so it follows the call from its INVITE to its end (a call that fails, is
// cancelled or times out leaves the profile by itself). The check is made before anything is sent to the trunk; a call over the cap
// is refused with 503 and counted in the stats table (cac_refused, cac_refused_emergency). The count is read, not reserved, so
// INVITEs handled at the same instant can exceed the cap by at most the number of Kamailio workers inside the short gap between the read and the set. A retransmission of an INVITE whose call slot is held is not judged again.

// cappedTrunks returns the trunks with max_calls, in name order.
func cappedTrunks(c config.Config) []config.Trunk {
	var out []config.Trunk
	for _, t := range sortedTrunks(c) {
		if t.MaxCalls > 0 {
			out = append(out, t)
		}
	}
	return out
}

func sortedTrunks(c config.Config) []config.Trunk {
	out := append([]config.Trunk(nil), c.Trunks...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// capProfile names the dialog profile of a capped trunk: the module allows only letters, digits and "_" in a profile name, and a trunk
// name may hold "-", so the profile is numbered by the trunk's place among the capped trunks.
func capIndex(c config.Config, t config.Trunk) int {
	for i, x := range cappedTrunks(c) {
		if x.Name == t.Name {
			return i + 1
		}
	}
	return 0
}

func capProfile(c config.Config, t config.Trunk) string {
	for i, x := range cappedTrunks(c) {
		if x.Name == t.Name {
			return fmt.Sprintf("cap_%d", i+1)
		}
	}
	return ""
}

// capProfiles is the value of the dialog module's profiles_no_value parameter.
func capProfiles(c config.Config) string {
	var names []string
	for _, t := range cappedTrunks(c) {
		names = append(names, capProfile(c, t))
	}
	return strings.Join(names, ";")
}

// capSet is the statements, in the route that creates the dialog, that put the call in the profile of its trunk.
func capSet(c config.Config) string {
	var b strings.Builder
	for _, t := range cappedTrunks(c) {
		fmt.Fprintf(&b, "\tif ($var(trunkid) == \"%s\") {\n\t\tset_dlg_profile(\"%s\");\n%s\t}\n", t.Name, capProfile(c, t), preemptSet(c, t, capIndex(c, t)))
	}
	return b.String()
}

// capUnset is the statements that take a call out of the profile of its trunk (the one named by $dlg_var(trunk_id)), for a call that goes to another trunk.
func capUnset(c config.Config) string {
	var b strings.Builder
	for _, t := range cappedTrunks(c) {
		fmt.Fprintf(&b, "\t\t\tif ($dlg_var(trunk_id) == \"%s\") {\n\t\t\t\tunset_dlg_profile(\"%s\");\n\t\t\t}\n", t.Name, capProfile(c, t))
	}
	return b.String()
}

// capCheck is the statements, in a capped trunk's route, that refuse a call over the cap.
func capCheck(c config.Config, t config.Trunk) string {
	if t.MaxCalls <= 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\t\tif ($var(retx) != 1) {\n")
	fmt.Fprintf(&b, "\t\tif (get_profile_size(\"%s\", \"$var(capn)\")) {\n", capProfile(c, t))
	// A call to an emergency number (flag 5) that has nowhere else to go exceeds the cap (where it has somewhere, overflowSnippet moved it on and left the
	// route): a regular call may have to wait, a call to 911 never does.
	waive := "isflagset(5)"
	if listFailover(c) {
		waive += " && " + lastDestination
	}
	refuse := func(indent, counter string) string {
		return overflowSnippet(c, t, indent) + fmt.Sprintf("%[1]sif (%[5]s) {\n%[1]s\t$var(sk) = \"cac_exceeded_emergency\";\n%[1]s\troute(STAT_INC);\n%[1]s\troute(LOG_OK_G);\n"+
			"%[1]s\tif ($var(logok) == 1) {\n%[1]s\t\txlog(\"L_WARN\", \"trunk %[3]s: call to an emergency number goes on over the cap, $var(capn) calls are held (cap %[4]d)\\n\");\n%[1]s\t}\n"+
			"%[1]s} else {\n%[1]s\t$var(sk) = \"%[2]s\";\n%[1]s\troute(STAT_INC);\n%[1]s\troute(LOG_OK_T);\n"+
			"%[1]s\tif ($var(logok) == 1) {\n%[1]s\t\txlog(\"L_WARN\", \"trunk %[3]s: call refused, $var(capn) calls are held (cap %[4]d)\\n\");\n%[1]s\t}\n"+
			"%[1]s\tsl_send_reply(\"503\", \"Service Unavailable\");\n%[1]s\texit;\n%[1]s}\n",
			indent, counter, t.Name, t.MaxCalls, waive)
	}
	if c.Emergency != nil {
		// An emergency call may use the whole cap; a regular call the cap less the reserve.
		atCap := refuse("\t\t\t\t\t", "cac_refused_emergency")
		if t.Preemption {
			// At the whole cap an emergency call ends a regular call, and is refused with "Emergency Call Failed" only when none can be ended.
			atCap = preemptCheck(capIndex(c, t), refuse("\t\t\t\t\t\t", "cac_refused_emergency"))
			if elsewhere := goesElsewhere(c, t); elsewhere != "" {
				// A call with somewhere else to go that finds nobody to end here goes there.
				atCap = preemptOrOverflow(capIndex(c, t), elsewhere, refuse("\t\t\t\t\t\t", "cac_refused_emergency"))
			}
		}
		fmt.Fprintf(&b, "\t\t\tif (isflagset(2)) {\n\t\t\t\tif ($var(capn) >= %d) {\n%s\t\t\t\t}\n\t\t\t} else if ($var(capn) >= %d) {\n%s\t\t\t}\n",
			t.MaxCalls, atCap, t.MaxCalls-t.EmergencyReserved, refuse("\t\t\t\t", "cac_refused"))
	} else {
		fmt.Fprintf(&b, "\t\t\tif ($var(capn) >= %d) {\n%s\t\t\t}\n", t.MaxCalls, refuse("\t\t\t\t", "cac_refused"))
	}
	b.WriteString("\t\t}\n\t\t}\n")
	return b.String()
}

// Rate limit: a trunk may limit the rate of new calls (max_cps, with a burst). A token bucket per trunk: the tokens in the cps table, under that
// entry's lock, and the second they were last counted in the cpsts table, read and written only while that lock is held. It is refilled by the seconds that went by (the clock of the host is
// read in whole seconds, so a run of calls across a second boundary can take up to the burst plus one second's refill) and holds at most the
// burst; a call takes one token, and is refused with 503, counted as cps_refused, when there is none. A call refused by the cap does not take a
// token (the cap is checked first); a retransmission is not judged again; an emergency call (one the emergency class recognises, or a call to an emergency number from a trusted source) is not judged at all. The bucket starts full.

// cpsTrunks returns the trunks with max_cps, in name order.
func cpsTrunks(c config.Config) []config.Trunk {
	var out []config.Trunk
	for _, t := range sortedTrunks(c) {
		if t.MaxCPS > 0 {
			out = append(out, t)
		}
	}
	return out
}

// cpsIndex numbers a rate-limited trunk's bucket (the table's key names allow letters, digits and "_" only, and a trunk name may hold "-").
func cpsIndex(c config.Config, t config.Trunk) int {
	for i, x := range cpsTrunks(c) {
		if x.Name == t.Name {
			return i + 1
		}
	}
	return 0
}

// cpsCheck is the statements, in a rate-limited trunk's route, that refuse a call when the trunk's bucket is empty.
func cpsCheck(c config.Config, t config.Trunk) string {
	n := cpsIndex(c, t)
	if t.MaxCPS <= 0 || n == 0 {
		return ""
	}
	burst := t.Burst()
	tok, ts := fmt.Sprintf("cps=>tok_%d", n), fmt.Sprintf("cpsts=>ts_%d", n)
	var b strings.Builder
	b.WriteString("\t\tif ($var(retx) != 1) {\n")
	in := "\t\t\t\t"
	spared := ""
	if referPSAP(c) {
		spared = " && !isflagset(8)" // a 911 center's transfer call
	}
	if c.Emergency != nil {
		b.WriteString("\t\t\tif (!isflagset(2) && !isflagset(5)" + spared + ") {\n")
	} else {
		b.WriteString("\t\t\tif (!isflagset(5)" + spared + ") {\n") // a call to an emergency number takes no token
	}
	w := func(format string, args ...any) { fmt.Fprintf(&b, in+format+"\n", args...) }
	w(`sht_lock("%s");`, tok)
	w("$var(cpsnow) = $TS;") // not $Ts: that one is cached from the first time the message was looked at, before the lock; the bucket must see the time as it takes the lock
	// A missing entry is told from the entry itself: read into a variable it would be 0, not null.
	w("if ($sht(%s) == $null) {", tok)
	w("\t$var(cpstok) = %d;", burst)
	w("} else {")
	w("\t$var(cpstok) = $sht(%s);", tok)
	w("\t$var(cpsel) = $var(cpsnow) - $sht(%s);", ts)
	w("\tif ($var(cpsel) < 0) {")
	w("\t\t$var(cpsel) = 0;")
	w("\t}")
	// A second brings at least one token, so the burst's number of seconds fills the bucket whatever the rate; capping the time first keeps the
	// product below 2^31 even where the script's integers are 32 bits wide (the bounds of max_cps and cps_burst are chosen for it).
	w("\tif ($var(cpsel) > %d) {", burst)
	w("\t\t$var(cpsel) = %d;", burst)
	w("\t}")
	w("\t$var(cpstok) = $var(cpstok) + $var(cpsel) * %d;", t.MaxCPS)
	w("\tif ($var(cpstok) > %d) {", burst)
	w("\t\t$var(cpstok) = %d;", burst)
	w("\t}")
	w("}")
	w("$var(cpsok) = 0;")
	w("if ($var(cpstok) >= 1) {")
	w("\t$var(cpstok) = $var(cpstok) - 1;")
	w("\t$var(cpsok) = 1;")
	w("}")
	w("$sht(%s) = $var(cpstok);", tok)
	w("$sht(%s) = $var(cpsnow);", ts)
	w(`sht_unlock("%s");`, tok)
	w("if ($var(cpsok) == 0) {")
	b.WriteString(overflowSnippet(c, t, in+"\t"))
	w("\t$var(sk) = \"cps_refused\";")
	w("\troute(STAT_INC);")
	w("\troute(LOG_OK_T);")
	w("\tif ($var(logok) == 1) {")
	w("\t\txlog(\"L_WARN\", \"trunk %s: call refused, the rate limit (%d calls a second, burst %d) is reached\\n\");", t.Name, t.MaxCPS, burst)
	w("\t}")
	w("\tsl_send_reply(\"503\", \"Service Unavailable\");")
	w("\texit;")
	w("}")
	b.WriteString("\t\t\t}\n")
	b.WriteString("\t\t}\n")
	return b.String()
}

// blockRedirects is the condition under which a 3xx is refused, in a route where the call's trunk is $dlg_var(trunk_id), or "" when
// every trunk passes redirects. It fails closed: with no passing trunk it is "1" (no test on the trunk, so a missing value cannot let
// a 3xx through); otherwise it names the trunks that pass and refuses everything else.
func blockRedirects(c config.Config) string {
	var pass []string
	for _, t := range sortedTrunks(c) {
		if t.RedirectPolicy() == config.RedirectsPass {
			pass = append(pass, fmt.Sprintf("$dlg_var(trunk_id) == \"%s\"", t.Name))
		}
	}
	switch {
	case len(pass) == 0:
		return "1"
	case len(pass) == len(c.Trunks):
		return ""
	}
	return "!(" + strings.Join(pass, " || ") + ")"
}
