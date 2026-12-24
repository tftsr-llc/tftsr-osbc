// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"slices"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/numpattern"
)

// Number rules edit the user part of the Request-URI. The inbound rules are statements of route[DISPATCH] before the number is read for routing; the
// outbound rules for a trunk are in that trunk's block, before the Request-URI is made from the number. The first rule of a stage whose conditions
// hold edits the number, in the way numpattern.Edit does (which the live test checks on random numbers). A number that is not digits (after one
// "+"), the number of an emergency call, a call routed by location, a result that is empty, too long, or an emergency number: left as it is.
// Every value written into the script is validated (names, digits, patterns).

// numberSources says whether an inbound rule names where a call comes from.
func numberSources(c config.Config) bool {
	return slices.ContainsFunc(c.NumberRules, func(r config.NumberRule) bool {
		return r.Stage == config.NumberInbound && len(r.FromTrunks)+len(r.FromRules) > 0
	})
}

// numberEdits are the statements of the rules of a stage, empty when there is none.
func numberEdits(c config.Config, stage string) string {
	var rules []config.NumberRule
	for _, r := range c.NumberRules {
		if r.Stage == stage {
			rules = append(rules, r)
		}
	}
	if len(rules) == 0 {
		return ""
	}
	plan := c.Plan()
	emergency := "$var(nd) =~ \"^(" + strings.Join(plan.EmergencyNumbers, "|") + ")$\""
	if c.Emergency != nil {
		switch {
		case !hasLastTry(c):
			emergency = "isflagset(2) || " + emergency
		case stage == config.NumberOutbound: // a call that the last try routed goes out as an ordinary one
			emergency = "(isflagset(2) && !isflagset(6)) || " + emergency
		}
	}
	if c.LoST != nil {
		emergency = "$var(lostcall) == 1 || " + emergency
	}
	resultOK := "!($var(nn) =~ \"^(" + strings.Join(plan.EmergencyNumbers, "|") + ")$\")"
	var b strings.Builder
	fmt.Fprintf(&b, "\t# number rules (%s): the first whose pattern takes the number edits it; the number of an emergency call is left alone\n", stage)
	if stage == config.NumberInbound && numberSources(c) && !hasLastTry(c) {
		b.WriteString("\troute(SRC_GROUP);\n")
	}
	b.WriteString("\t$var(nd) = $rU;\n\t$var(np) = \"\";\n\tif ($var(nd) =~ \"^[+].\") {\n\t\t$var(np) = \"+\";\n\t\t$var(nd) = $(var(nd){s.substr,1,0});\n\t}\n")
	b.WriteString("\t$var(nnl) = $(var(nd){s.len});\n\t$var(nedit) = 0;\n")
	fmt.Fprintf(&b, "\t$var(nsos) = 0;\n\tif (%s) {\n\t\t$var(nsos) = 1;\n\t}\n", emergency)
	for _, r := range rules {
		conds := []string{"$var(nedit) == 0", "$var(nsos) == 0"}
		var sources []string
		for _, l := range []struct {
			name   string
			values []string
		}{{"grpt", r.FromTrunks}, {"grpr", r.FromRules}, {"otrunk", r.ToTrunks}} {
			if len(l.values) > 0 {
				sources = append(sources, fmt.Sprintf("$var(%s) =~ \"^(%s)$\"", l.name, strings.Join(l.values, "|")))
			}
		}
		if len(sources) == 2 {
			conds = append(conds, "("+strings.Join(sources, " || ")+")")
		} else {
			conds = append(conds, sources...)
		}
		e := r.Edit()
		cut := e.RemoveLeft + e.RemoveRight
		conds = append(conds, fmt.Sprintf("$var(nd) =~ \"%s\"", r.Parsed().Regexp()))
		// the rule that takes the number is the only one of its stage, whether or not the edit is done (numpattern.Edit.Apply)
		fmt.Fprintf(&b, "\t# number rule %s\n\tif (%s) {\n\t\t$var(nedit) = 1;\n\t\tif ($var(nnl) <= %d) {\n", r.Name, strings.Join(conds, " && "), min(numpattern.MaxNumber, numpattern.MaxNumber+cut-len(e.Prefix)-len(e.Suffix)))
		core := fmt.Sprintf("$(var(nd){s.substr,%d,0})", e.RemoveLeft)
		if e.RemoveRight > 0 {
			fmt.Fprintf(&b, "\t\t\t$var(nlen) = $var(nnl) - %d;\n", cut)
			core = fmt.Sprintf("$(var(nd){s.substr,%d,$var(nlen)})", e.RemoveLeft)
		}
		expr := fmt.Sprintf("\"%s\" + %s", e.Prefix, core)
		if e.Suffix != "" {
			expr += fmt.Sprintf(" + \"%s\"", e.Suffix)
		}
		fmt.Fprintf(&b, "\t\t\t$var(nn) = %s;\n\t\t\tif (%s) {\n\t\t\t\t$rU = $var(np) + $var(nn);\n\t\t\t}\n\t\t}\n\t}\n", expr, resultOK)
	}
	return b.String()
}

// hasLastTry says whether a call may be marked as an emergency while there are inbound number rules. Its number is routed as it was dialled; only when nothing
// fits do the number rules edit it, and it is routed once more (docs/EMERGENCY.md, "Where a marked call goes").
func hasLastTry(c config.Config) bool {
	return c.Emergency != nil && slices.ContainsFunc(c.NumberRules, func(r config.NumberRule) bool { return r.Stage == config.NumberInbound })
}

// lastTry are the statements of route[DISPATCH] that route such a call. Flag 6 goes with the call into its failure route: the outbound rules read it there too.
// An emergency number always has a destination, and route[NUM_IN] neither edits one nor makes one.
func lastTry(c config.Config, plan config.Plan) string {
	keep, group := "", ""
	if selectsOnSource(plan) {
		group = "\troute(SRC_GROUP);\n" // once, for the number rules and the routing rules
	}
	if listFailover(c) {
		keep = "\t\t%s$var(oru) = $ru;\n" // the destinations that follow are sent the number as the inbound rules left it
	}
	at := func(indent string) string { return strings.ReplaceAll(keep, "%s", indent) }
	return group + "\tif (!isflagset(2)) {\n\t\troute(NUM_IN);\n" + at("") + "\t}\n\troute(BY_NUMBER);\n" +
		"\t# a call marked as an emergency that nothing takes as it was dialled: the number rules edit it as an ordinary one, and it is routed once more\n" +
		"\tif ($var(found) == 0 && isflagset(2)) {\n\t\troute(NUM_IN);\n\t\tif ($var(nedit) == 1) {\n\t\t\tsetflag(6);\n" + at("\t") + "\t\t\troute(BY_NUMBER);\n\t\t}\n\t}\n"
}

// numberInRoute is route[NUM_IN], the inbound rules, for the two places that need them.
func numberInRoute(c config.Config) string {
	if !hasLastTry(c) {
		return ""
	}
	return "\n# route[NUM_IN]: the inbound number rules.\nroute[NUM_IN] {\n" + numberEdits(c, config.NumberInbound) + "}\n"
}

// numberCall is what a trunk's block does before the Request-URI is made: it names the trunk and calls route[NUM_OUT], when an outbound rule applies to it.
func numberCall(c config.Config, trunk string) string {
	for _, r := range c.NumberRules {
		if r.Stage == config.NumberOutbound && (len(r.ToTrunks) == 0 || slices.Contains(r.ToTrunks, trunk)) {
			return fmt.Sprintf("\t\t$var(otrunk) = \"%s\";\n\t\troute(NUM_OUT);\n", trunk)
		}
	}
	return ""
}

// numberOutRoute is route[NUM_OUT]: the outbound rules, once, for the trunk $var(otrunk).
func numberOutRoute(c config.Config) string {
	body := numberEdits(c, config.NumberOutbound)
	if body == "" {
		return ""
	}
	return "\n# route[NUM_OUT]: the outbound number rules for the trunk $var(otrunk).\nroute[NUM_OUT] {\n" + body + "}\n"
}
