// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"slices"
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
	b.WriteString("\t$var(fk_ru) = $ru;\n\t$var(fk_du) = $du;\n\t$var(fk_id) = $var(trunkid);\n\t$var(fk_dyn) = $var(trunkdyn);\n\t$var(fkl) = $var(trunkid);\n\t$var(fkdu) = $du;\n")
	for _, n := range []string{"rn1", "rn2", "rn3"} {
		b.WriteString("\tif ($var(" + n + ") =~ \".\") {\n")
		b.WriteString("\t\t$var(ovrt) = $var(" + n + ");\n\t\t$ru = $var(oru);\n\t\troute(DISPATCH_ALT);\n")
		b.WriteString("\t\tif ($var(ovfno) == 0) {\n\t\t\tappend_branch(\"$ru\");\n\t\t\t$var(fkl) = $var(fkl) + \",\" + $var(trunkid);\n\t\t\t$var(fkdu) = $var(fkdu) + \",\" + $du;\n\t\t}\n")
		b.WriteString("\t}\n")
	}
	b.WriteString("\t$ru = $var(fk_ru);\n\t$du = $var(fk_du);\n\t$var(trunkid) = $var(fk_id);\n\t$var(trunkdyn) = $var(fk_dyn);\n")
	// the branches in the order they were made: a reply says which it is by its number
	b.WriteString("\tif ($var(fkl) =~ \",\") {\n\t\t$dlg_var(fkl) = $var(fkl);\n\t\t$dlg_var(fkdu) = $var(fkdu);\n\t\t$var(sk) = \"fork_started\";\n\t\troute(STAT_INC);\n")
	if c.I3Logging != nil {
		// the record of the call says "parallel" for the addresses it is sent to after the first
		b.WriteString("\t\tif ($dlg_var(i3tok) != $null) {\n\t\t\t$sht(i3done=>\"f|\" + $dlg_var(i3tok)) = 1;\n\t\t}\n")
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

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
	}
	b.WriteString("}\n")
	return b.String()
}
