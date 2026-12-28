// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// A routing rule in the parallel mode rings its destinations at once (docs/CONFIG.md). The first destination is set up by route[DISPATCH] as for any call;
// the others are set up by the same code that moves a call on (route[DISPATCH_ALT]) and each becomes a branch of the one INVITE, which Kamailio sends
// to all of them together. An emergency call never takes such a rule (the configuration cannot name an emergency number in it, and the rule's test
// carries the one for calls marked as emergencies), so what an emergency call gets is the serial routing that it always had.

// forkOn says whether any rule rings its destinations at once.
func forkOn(c config.Config) bool {
	return slices.ContainsFunc(c.Routing, func(r config.RoutingRule) bool { return r.Parallel() })
}

// forkRoutes is route[FORK_BRANCHES], or nothing when no rule is parallel.
func forkRoutes(c config.Config) string {
	if !forkOn(c) {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n# route[FORK_BRANCHES]: the destinations after the first one of a parallel rule ($var(rn1) to $var(rn3)) each get a branch of the INVITE. A destination\n")
	b.WriteString("# that would refuse the call (a call limit, a call rate, no verified certificate) gets none. The first destination's setup is put back after them.\n")
	b.WriteString("route[FORK_BRANCHES] {\n")
	old := ""
	if named(c) {
		// what each branch does when its trunk does not answer at the address its name moved to shortly before DNS fell silent
		old = "\troute(DNS_OLD);\n\tif ($var(dnsh) =~ \".\") {\n\t\t$avp(fkor) = $ru;\n\t\t$avp(fkou) = $var(dnsu);\n\t\t$avp(fkot) = $var(trunkid);\n\t}\n"
		b.WriteString(old)
	}
	b.WriteString("\t$var(fk_ru) = $ru;\n\t$var(fk_du) = $du;\n\t$var(fk_id) = $var(trunkid);\n\t$var(fk_dyn) = $var(trunkdyn);\n\t$var(fkl) = $var(trunkid);\n\t$var(fkdu) = $du;\n")
	for _, n := range []string{"rn1", "rn2", "rn3"} {
		b.WriteString("\tif ($var(" + n + ") =~ \".\") {\n")
		b.WriteString("\t\t$var(ovrt) = $var(" + n + ");\n\t\t$ru = $var(oru);\n\t\troute(DISPATCH_ALT);\n")
		b.WriteString("\t\tif ($var(ovfno) == 0) {\n\t\t\tappend_branch(\"$ru\");\n\t\t\t$var(fkl) = $var(fkl) + \",\" + $var(trunkid);\n\t\t\t$var(fkdu) = $var(fkdu) + \",\" + $du;\n" + old + "\t\t}\n")
		b.WriteString("\t}\n")
	}
	b.WriteString("\t$ru = $var(fk_ru);\n\t$du = $var(fk_du);\n\t$var(trunkid) = $var(fk_id);\n\t$var(trunkdyn) = $var(fk_dyn);\n")
	// the branches in the order they were made: a reply says which it is by its number
	b.WriteString("\tif ($var(fkl) =~ \",\") {\n\t\t$dlg_var(fkl) = $var(fkl);\n\t\t$dlg_var(fkdu) = $var(fkdu);\n\t\t$var(sk) = \"fork_started\";\n\t\troute(STAT_INC);\n")
	if old != "" {
		b.WriteString("\t\t$dlg_var(dnsu) = $null;\n\t\t$dlg_var(dnsh) = $null;\n\t\tif ($avp(fkou) != $null) {\n\t\t\t$dlg_var(fkold) = \"1\";\n\t\t\tt_set_fr(" + noProgFR(c) + ", 3000);\n\t\t}\n")
	}
	if c.I3Logging != nil {
		// the record of the call says "parallel" for the addresses it is sent to after the first
		b.WriteString("\t\tif ($dlg_var(i3tok) != $null) {\n\t\t\t$sht(i3done=>\"f|\" + $dlg_var(i3tok)) = 1;\n\t\t}\n")
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// forkOldRoute is route[FORK_OLD]: no destination of a parallel rule took the call, and some of them are known by an address from before their name moved. Those are
// rung together, as the first ones were; the branches count on from the first ones.
func forkOldRoute(c config.Config) string {
	if !forkOn(c) || !named(c) {
		return ""
	}
	return `
# route[FORK_OLD]: in failure_route[MEDIA_FAIL], a branch for each old address that route[FORK_BRANCHES] kept, the last one as the destination of the message itself.
route[FORK_OLD] {
	$dlg_var(fkold) = $null;
	$var(fkn) = 0;
	$var(fkl) = "";
	$var(fkdu) = "";
	while ($avp(fkou) != $null && $var(fkn) < 4) {
		$var(fkn) = $var(fkn) + 1;
		$ru = $avp(fkor);
		$du = $avp(fkou);
		$var(fkt) = $avp(fkot);
		$avp(fkor) = $null;
		$avp(fkou) = $null;
		$avp(fkot) = $null;
		if ($avp(fkou) != $null) {
			append_branch("$ru");
			$var(fkl) = $var(fkl) + "," + $var(fkt);
			$var(fkdu) = $var(fkdu) + "," + $du;
		} else {
			# (the branch of the message itself is the first one tm makes)
			$var(fkl) = "," + $var(fkt) + $var(fkl);
			$var(fkdu) = "," + $du + $var(fkdu);
		}
	}
	$dlg_var(fkl) = $dlg_var(fkl) + $var(fkl);
	$dlg_var(fkdu) = $dlg_var(fkdu) + $var(fkdu);
	$var(sk) = "dns_old_address";
	route(STAT_INC);
}
`
}

// noProgFR is the time of a destination that may be left for another one: how long it has to say more than 100 ("0": the default of tm).
func noProgFR(c config.Config) string { return strconv.Itoa(c.Timers.NoProgress() * 1000) }

// forkMembers are the trunks that any parallel rule names, sorted.
func forkMembers(c config.Config) []config.Trunk {
	var out []config.Trunk
	for _, t := range sortedTrunks(c) {
		if slices.ContainsFunc(c.Routing, func(r config.RoutingRule) bool { return r.Parallel() && slices.Contains(r.To, t.Name) }) {
			out = append(out, t)
		}
	}
	return out
}

// forkWinner is the statements of route[FORK_WIN] that say what a trunk is to the call once it has answered: its name, whether its address is learned from
// its first answer, and the destination the call's later requests go to: the one its branch was sent to.
func forkWinner(c config.Config) string {
	var b strings.Builder
	for _, t := range forkMembers(c) {
		dyn := 0
		if len(sourcesOf(t)) == 0 {
			dyn = 1
		}
		fmt.Fprintf(&b, "\tif ($var(fkw) =~ \"^%s$\") {\n\t\t$var(trunkid) = \"%s\";\n\t\t$var(trunkdyn) = %d;\n\t\t$var(wdu) = $(dlg_var(fkdu){s.select,$var(fki),,});\n\t}\n", t.Name, t.Name, dyn)
	}
	return b.String()
}

// forkSources is route[FORK_SRC]: $var(fksrc) = 1 when the packet comes from an address of a trunk that a parallel rule names. A branch that answers after
// the call was answered is looked at only if it does, and what it is answered with goes to that address.
func forkSources(c config.Config) string {
	if !forkOn(c) {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n# route[FORK_SRC]: $var(fksrc) = 1 when the source is an address of a trunk that a parallel rule names.\nroute[FORK_SRC] {\n\t$var(fksrc) = 0;\n")
	seen := map[string]bool{}
	for _, t := range forkMembers(c) {
		for _, ip := range sourcesOf(t) {
			if !seen[ip] {
				seen[ip] = true
				fmt.Fprintf(&b, "\tif ($si == %q) {\n\t\t$var(fksrc) = 1;\n\t}\n", ip)
			}
		}
		for _, m := range c.SIPMembers(t) {
			if !m.Plain() || !seen[m.Single()] {
				fmt.Fprintf(&b, "\tif (%s) {\n\t\t$var(fksrc) = 1;\n\t}\n", memberCond(m))
			}
		}
	}
	b.WriteString("}\n")
	return b.String()
}
