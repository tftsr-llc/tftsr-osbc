// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"slices"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The routing rules are tests in route[DISPATCH], in the order written, before the route table: the first whose conditions hold names the trunk. A
// rule that names a source needs to know it, which route[SRC_GROUP] works out: the classification rule that admitted the call (route[SRC_RULE],
// read as route[SRC_TRUSTED] reads it) and, whatever that is, the trunk whose address the call comes from. An emergency call is left to the route
// table unless a rule's prefix names an emergency number; one that is only marked and that the table has nothing for reads the rules after it (markedTests). Every value written into the script is validated (names, digits, canonical addresses).

// selectsOnSource says whether any routing rule or inbound number rule names where a call comes from.
func selectsOnSource(plan config.Plan) bool {
	return slices.ContainsFunc(plan.Rules, func(r config.RoutingRule) bool { return len(r.FromTrunks)+len(r.FromRules) > 0 }) ||
		slices.ContainsFunc(plan.Numbers, func(r config.NumberRule) bool { return len(r.FromTrunks)+len(r.FromRules) > 0 })
}

// emergencyParameters are the statements that read an emergency number without the parameters of the user part, as the checks for one do (route[GUARANTEE]):
// "sip:911;phone-context=+1@host" is a call to 911, and no rule or route is written for the longer text. $rU is as it was, so the trunk gets what the caller sent.
func emergencyParameters(plan config.Plan) string {
	if len(plan.EmergencyNumbers) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\t# an emergency number is the number without the parameters of the user part (911;phone-context=+1)\n")
	for _, n := range plan.EmergencyNumbers {
		fmt.Fprintf(&b, "\tif ($var(num) =~ \"^%[1]s;\") {\n\t\t$var(num) = \"%[1]s\";\n\t}\n", n)
	}
	return b.String()
}

// ruleTests are the statements of the rules. $var(found) is 0 before them and $var(num) is the number asked for. marked says whether the script
// knows calls marked as emergencies (flag 2), and grouped that the groups were worked out already (number rules).
func ruleTests(plan config.Plan, marked, grouped bool) string {
	if len(plan.Rules) == 0 {
		return ""
	}
	var b strings.Builder
	if selectsOnSource(plan) && !grouped {
		b.WriteString("\troute(SRC_GROUP);\n")
	}
	sos := fmt.Sprintf("$var(num) =~ \"^(%s)$\"", strings.Join(plan.EmergencyNumbers, "|"))
	if marked {
		sos = "isflagset(2) || " + sos
	}
	fmt.Fprintf(&b, "\t# an emergency call goes where a rule that names its number sends it, else by the route table\n\t$var(sos) = 0;\n\tif (%s) {\n\t\t$var(sos) = 1;\n\t}\n", sos)
	if readTwice(plan) {
		if forksRules(plan) {
			// a strong emergency marker from a source that may not mark leaves the call a regular one, which is never ended to make room: it is not forked either
			b.WriteString("\t$var(mayfork) = 1;\n\tif (isflagset(4)) {\n\t\t$var(mayfork) = 0;\n\t}\n")
		}
		b.WriteString("\troute(RULES);\n")
	} else {
		b.WriteString(ruleStatements(plan, marked))
	}
	return b.String()
}

// readTwice says whether a call that is marked as an emergency may follow rules of ordinary numbers. The rules are then in a route of their own, route[RULES], which
// is called before the route table and again after it: a second text of up to 256 rules is more than the private memory of a process has room for.
func readTwice(plan config.Plan) bool {
	return slices.ContainsFunc(plan.Rules, config.RoutingRule.Marked)
}

// forksRules says whether a rule rings several trunks at once.
func forksRules(plan config.Plan) bool {
	return slices.ContainsFunc(plan.Rules, config.RoutingRule.Parallel)
}

// rulesRoute is route[RULES], or nothing when the rules are read once.
func rulesRoute(plan config.Plan) string {
	if !readTwice(plan) {
		return ""
	}
	return "\n# route[RULES]: the routing rules. $var(sos) = 1 leaves out those that are not written for an emergency number.\nroute[RULES] {\n" + ruleStatements(plan, true) + "}\n"
}

// byNumber are the statements that look for the destination of the number in $rU: the rules, the route table (prefixes of the lengths lens, longest first), and
// the rules again for a call that is only marked as an emergency.
func byNumber(c config.Config, plan config.Plan, lens []int) string {
	var b strings.Builder
	b.WriteString("\t$var(num) = $rU;\n\tif ($var(num) =~ \"^[+].\") {\n\t\t$var(num) = $(var(num){s.substr,1,0});\n\t}\n")
	b.WriteString(emergencyParameters(plan))
	b.WriteString(ruleTests(plan, c.Emergency != nil, numberSources(c) || hasLastTry(c)))
	if len(lens) > 0 {
		b.WriteString("\tif ($var(num) =~ \"^[0-9]+$\") {\n\t\t$var(nl) = $(var(num){s.len});\n")
		for i, l := range lens {
			guard := ""
			if i > 0 || len(plan.Rules) > 0 {
				guard = "$var(found) == 0 && "
			}
			fmt.Fprintf(&b, "\t\tif (%s$var(nl) >= %d) {\n\t\t\t$var(pfx) = $(var(num){s.substr,0,%d});\n\t\t\tif ($sht(routes=>$var(pfx)) != $null) {\n\t\t\t\t$var(rt) = $sht(routes=>$var(pfx));\n\t\t\t\t$var(found) = 1;\n\t\t\t}\n\t\t}\n", guard, l, l)
		}
		b.WriteString("\t}\n")
	}
	b.WriteString(markedTests(plan))
	return b.String()
}

// markedTests are the statements that follow the route table, or nothing when the configuration has no such rule: a call that is marked as an emergency, asks
// for an ordinary number and has no route follows the rules of an ordinary call. An emergency number never comes here, whatever $var(found) says.
func markedTests(plan config.Plan) string {
	if !readTwice(plan) {
		return ""
	}
	var before, after string
	if forksRules(plan) {
		// an emergency call takes a parallel rule too, but tries its trunks in order. This is said here once and not in each rule, for the memory it takes.
		before = "\t\t$var(mayfork) = 1;\n"
		after = fmt.Sprintf("\t\tif ($var(fork) == 1) {\n\t\t\t$var(fork) = 0;\n\t\t\t$var(rset) = \"%d\";\n\t\t}\n", slices.Index(failoverReplyLists(plan.Rules), replyList(markedParallel(plan)))+1)
	}
	return fmt.Sprintf("\t# a call marked as an emergency that no route fits follows the rules for its number; it stays an emergency call\n"+
		"\tif ($var(found) == 0 && isflagset(2) && !($var(num) =~ \"^(%s)$\")) {\n\t\t$var(sos) = 0;\n%s\t\troute(RULES);\n%s\t}\n", strings.Join(plan.EmergencyNumbers, "|"), before, after)
}

// ruleStatements are the tests of the rules, one after another. A copy of a rule for marked calls is not written: the rule itself does what the copy says when it
// takes such a call, which it can only after the route table.
func ruleStatements(plan config.Plan, marked bool) string {
	var b strings.Builder
	lists := failoverReplyLists(plan.Rules)
	for _, r := range plan.Rules {
		if r.Marked() {
			continue
		}
		conds := []string{"$var(found) == 0"}
		if !r.NamesEmergency(plan.EmergencyNumbers) {
			conds = append(conds, "$var(sos) == 0")
		}
		if r.Parallel() && marked {
			conds = append(conds, "$var(mayfork) == 1")
		}
		var sources []string
		for _, l := range []struct {
			name   string
			values []string
		}{{"grpt", r.FromTrunks}, {"grpr", r.FromRules}} {
			if len(l.values) > 0 {
				sources = append(sources, fmt.Sprintf("$var(%s) =~ \"^(%s)$\"", l.name, strings.Join(l.values, "|")))
			}
		}
		if len(sources) == 2 {
			conds = append(conds, "("+strings.Join(sources, " || ")+")")
		} else {
			conds = append(conds, sources...)
		}
		// a number is digits, as in the route table
		conds = append(conds, fmt.Sprintf("$var(num) =~ \"%s\"", r.Numbers().Regexp()))
		fmt.Fprintf(&b, "\t# routing rule %s\n\tif (%s) {\n\t\t$var(rt) = \"%s\";\n", r.Name, strings.Join(conds, " && "), r.To[0])
		if len(r.To) > 1 {
			for i, n := range r.To[1:] {
				fmt.Fprintf(&b, "\t\t$var(rn%d) = \"%s\";\n", i+1, n)
			}
			if r.Parallel() {
				// the call rings them all at once: there is no list of replies that moves it on
				b.WriteString("\t\t$var(fork) = 1;\n")
			} else {
				fmt.Fprintf(&b, "\t\t$var(rset) = \"%d\";\n", slices.Index(lists, replyList(r))+1)
			}
		}
		if r.Record {
			b.WriteString("\t\t$var(recrule) = 1;\n")
		}
		b.WriteString("\t\t$var(found) = 1;\n\t}\n")
	}
	return b.String()
}

// markedParallel is a parallel rule as a marked call follows it (config.WithEmergencyNet): all of them move on after the same replies.
func markedParallel(plan config.Plan) config.RoutingRule {
	p := plan.Rules[slices.IndexFunc(plan.Rules, config.RoutingRule.Parallel)]
	return plan.Rules[slices.IndexFunc(plan.Rules, func(r config.RoutingRule) bool { return r.MarkedCopyOf(p.Name) })]
}

// groupRoute is route[SRC_GROUP] and route[SRC_RULE], or nothing when no rule names a source.
func groupRoute(c config.Config, plan config.Plan) string {
	if !selectsOnSource(plan) {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n# $var(grpr) is the classification rule that admits the source, if one does.\nroute[SRC_RULE] {\n\t$var(grpr) = \"\";\n")
	b.WriteString(classTests(plan, func(r config.ClassRule) string {
		if r.Reject {
			return "$var(grpr) = \"\";"
		}
		return "$var(grpr) = \"" + r.Rule + "\";"
	}))
	b.WriteString("}\n\n# Where a call comes from: $var(grpr) as above, and $var(grpt) the trunk whose address it is, if a routing rule names that trunk.\nroute[SRC_GROUP] {\n\troute(SRC_RULE);\n\t$var(grpt) = \"\";\n")
	selected := map[string]bool{}
	for _, r := range plan.Rules {
		for _, t := range r.FromTrunks {
			selected[t] = true
		}
	}
	for _, r := range plan.Numbers {
		for _, t := range r.FromTrunks {
			selected[t] = true
		}
	}
	for _, r := range plan.Classification {
		if r.Rule != "" || !selected[r.Group] {
			continue
		}
		fmt.Fprintf(&b, "\tif (%s) {\n\t\t$var(grpt) = \"%s\";\n\t\treturn;\n\t}\n", fromTrunk(r), r.Group)
	}
	b.WriteString("}\n")
	return b.String()
}

// fromTrunk is the condition that a call comes from the trunk whose own classification rule r is, or "" when no written address says so. A host name of a proxy set
// is no part of it: as with a trunk's own host name, what it resolves to never says which trunk a call is from.
func fromTrunk(r config.ClassRule) string {
	var sources []string
	for _, a := range r.Addresses {
		sources = append(sources, fmt.Sprintf("$si == \"%s\"", a))
	}
	for _, m := range r.Members {
		if m.Host == "" && (!m.Plain() || !slices.Contains(r.Addresses, m.Single())) {
			sources = append(sources, orParts(memberCond(m)))
		}
	}
	cond := strings.Join(sources, " || ")
	if r.Local != "" {
		if len(sources) > 1 {
			cond = "(" + cond + ")"
		}
		cond = fmt.Sprintf("$Ri == \"%s\" && %s", r.Local, cond)
	}
	return cond
}

// byRules says whether some trunk's calls to an emergency number follow the rules instead of a location lookup.
func byRules(c config.Config) bool {
	return c.LoST != nil && slices.ContainsFunc(c.Trunks, func(t config.Trunk) bool { return t.EmergencyByRules })
}

// byRulesRoute is route[BY_RULES], or nothing when no trunk has the setting.
func byRulesRoute(c config.Config, plan config.Plan) string {
	if !byRules(c) {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n# $var(byrules) = 1 when the call comes from a trunk with emergency_by_rules.\nroute[BY_RULES] {\n\t$var(byrules) = 0;\n")
	for _, r := range plan.Classification {
		if r.Rule == "" && slices.ContainsFunc(c.Trunks, func(t config.Trunk) bool { return t.Name == r.Group && t.EmergencyByRules }) {
			fmt.Fprintf(&b, "\tif (%s) {\n\t\t$var(byrules) = 1;\n\t\treturn;\n\t}\n", fromTrunk(r))
		}
	}
	b.WriteString("}\n")
	return b.String()
}

// mediaCallerRoute is route[MEDIA_CALLER], or nothing when no side of any call has a choice of media_source: the words for the media of the caller. A trunk is known by
// its address, whatever rule let its call in; everybody else gets the choice of the security section. Not an address a host name resolved to: which name is not
// known here, it may be that of a trunk with another choice, and a wrong one silences the caller, so the relay is told nothing.
func mediaCallerRoute(c config.Config, plan config.Plan) string {
	if !c.UsesMediaSource() {
		return ""
	}
	trunks := map[string]config.Trunk{}
	for _, t := range c.Trunks {
		trunks[t.Name] = t
	}
	other := config.MediaSourceFlags(c.Security.MediaSource)
	names := boundNames(c)
	byName := other != "" && len(plan.Hosts())+len(names) > 0
	var b strings.Builder
	fmt.Fprintf(&b, "\n# $var(csrc) is what the relay is told about the media of the caller (media_source).\nroute[MEDIA_CALLER] {\n\t$var(csrc) = \"%s\";\n", other)
	for _, r := range plan.Classification {
		t, ok := trunks[r.Group]
		if r.Rule != "" || !ok || fromTrunk(r) == "" {
			continue
		}
		if words := c.CallerMediaFlags(t); words != other || byName { // the written addresses first: the name can resolve to them too
			fmt.Fprintf(&b, "\tif (%s) {\n\t\t$var(csrc) = \"%s\";\n\t\treturn;\n\t}\n", fromTrunk(r), words)
		}
	}
	if byName && len(plan.Hosts()) > 0 {
		b.WriteString("\tif ($sht(dnstrusted=>$si) != $null) {\n\t\t$var(csrc) = \"\";\n\t\treturn;\n\t}\n")
	}
	if byName {
		for _, name := range names {
			fmt.Fprintf(&b, "\tif ($sht(dnsby=>%s::$si) != $null) {\n\t\t$var(csrc) = \"\";\n\t\treturn;\n\t}\n", name)
		}
	}
	b.WriteString("}\n")
	return b.String()
}
