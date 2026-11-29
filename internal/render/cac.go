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
		fmt.Fprintf(&b, "\tif ($var(trunkid) == \"%s\") {\n\t\tset_dlg_profile(\"%s\");\n\t}\n", t.Name, capProfile(c, t))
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
	refuse := func(indent, counter string) string {
		return fmt.Sprintf("%s$var(sk) = \"%s\";\n%sroute(STAT_INC);\n%sroute(LOG_OK);\n%sif ($var(logok) == 1) {\n%s\txlog(\"L_WARN\", \"trunk %s: call refused, $var(capn) calls are held (cap %d)\\n\");\n%s}\n%ssl_send_reply(\"503\", \"Service Unavailable\");\n%sexit;\n",
			indent, counter, indent, indent, indent, indent, t.Name, t.MaxCalls, indent, indent, indent)
	}
	if c.Emergency != nil {
		// An emergency call may use the whole cap; a regular call the cap less the reserve.
		fmt.Fprintf(&b, "\t\t\tif (isflagset(2)) {\n\t\t\t\tif ($var(capn) >= %d) {\n%s\t\t\t\t}\n\t\t\t} else if ($var(capn) >= %d) {\n%s\t\t\t}\n",
			t.MaxCalls, refuse("\t\t\t\t\t", "cac_refused_emergency"), t.MaxCalls-t.EmergencyReserved, refuse("\t\t\t\t", "cac_refused"))
	} else {
		fmt.Fprintf(&b, "\t\t\tif ($var(capn) >= %d) {\n%s\t\t\t}\n", t.MaxCalls, refuse("\t\t\t\t", "cac_refused"))
	}
	b.WriteString("\t\t}\n\t\t}\n")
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
