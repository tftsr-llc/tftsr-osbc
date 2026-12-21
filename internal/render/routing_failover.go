// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// A routing rule with several destinations moves a call along its list (docs/CONFIG.md). Two moments:
//
//   - before anything is sent: a destination that would refuse the call (call limit, call rate, no verified certificate, no address up) is passed over
//     (route[NEXT_TRUNK], with the names of those that follow in $var(rn1) to $var(rn3));
//   - after the INVITE was sent: the destination does not answer, or answers one of the rule's failover_on replies, and has not rung
//     (failure_route[MEDIA_FAIL], route[ROUTE_MOVE], with the names kept in the call).
//
// The destinations of a rule are offered the same media (the configuration is refused otherwise), so the call keeps its media session.

// routeSlots is how many destinations after the first a call keeps ($var(rn1) to $var(rn7), and the same in the dialog): an emergency call is tried on up to
// config.MaxEmergencyChain trunks.
const routeSlots = config.MaxEmergencyChain - 1

// lastDestination is the condition, in a trunk's setup of route[DISPATCH] and route[NEXT_TRUNK], that no destination is left after this one; the setup
// of a trunk in a failure route (where the destinations left are the call's own) says it with lastDestinationInCall.
const (
	lastDestination       = `!($var(rn1) =~ ".")`
	lastDestinationInCall = `$dlg_var(rn1) == $null`
)

// leads says whether a rule names the trunk with another after it, and follows whether one names it after another.
func leads(c config.Config, name string) bool {
	return slices.ContainsFunc(c.Routing, func(r config.RoutingRule) bool {
		return len(r.To) > 0 && slices.Contains(r.To[:len(r.To)-1], name)
	})
}

func follows(c config.Config, name string) bool {
	return slices.ContainsFunc(c.Routing, func(r config.RoutingRule) bool {
		return len(r.To) > 0 && slices.Contains(r.To[1:], name)
	})
}

// listFailover says whether any rule has several destinations.
func listFailover(c config.Config) bool {
	return slices.ContainsFunc(c.Routing, func(r config.RoutingRule) bool { return len(r.To) > 1 })
}

// failoverReplyLists are the distinct lists of replies that move a call on, in the order the rules first use them: a call keeps the number of its
// rule's list, from 1 ($var(rset)).
func failoverReplyLists(rules []config.RoutingRule) []string {
	var out []string
	for _, r := range rules {
		if list := replyList(r); list != "" && !slices.Contains(out, list) {
			out = append(out, list)
		}
	}
	return out
}

// replyList is the rule's replies as a pattern of reply codes, empty with one destination.
func replyList(r config.RoutingRule) string {
	var codes []string
	for _, code := range r.FailoverReplies() {
		codes = append(codes, strconv.Itoa(code))
	}
	return strings.Join(codes, "|")
}

// failoverReplyTests is the condition on the reply a destination answered, by the call's list.
func failoverReplyTests(rules []config.RoutingRule) string {
	var tests []string
	for i, list := range failoverReplyLists(rules) {
		tests = append(tests, fmt.Sprintf("($dlg_var(rset) == \"%d\" && t_check_status(\"%s\"))", i+1, list))
	}
	return strings.Join(tests, " || ")
}

// nextSnippet is what a refusal of a destination does first: with another destination left the call goes to it instead, with the Request-URI the
// caller sent. Empty for a trunk no rule names before another.
func nextSnippet(c config.Config, t config.Trunk, in string) string {
	if !leads(c, t.Name) {
		return ""
	}
	return fmt.Sprintf("%[1]sif ($var(rn1) =~ \".\") {\n%[1]s\t$var(sk) = \"route_skipped\";\n%[1]s\troute(STAT_INC);\n"+
		"%[1]s\troute(LOG_OK_T);\n%[1]s\tif ($var(logok) == 1) {\n%[1]s\t\txlog(\"L_WARN\", \"trunk %[2]s cannot take the call from $si, it goes to the next destination\\n\");\n%[1]s\t}\n"+
		"%[1]s\t$var(pvneed) = 0;\n%[1]s\t$ru = $var(oru);\n%[1]s\troute(NEXT_TRUNK);\n%[1]s\treturn;\n%[1]s}\n", in, t.Name)
}

// dynLine is the line of a trunk's setup after which its checks start.
var dynLine = regexp.MustCompile(`\t\t\$var\(trunkdyn\) = \d;\n`)

// passOver is what a destination passed over in the failure route does not do: count a refused call or log one. The call may still be delivered, and a
// refusal counter of an emergency call pages; route[ROUTE_MOVE] counts the pass, and the call's failure when none is left.
var passOver = strings.NewReplacer("route(STAT_INC);", "$var(sk) = \"\";", "route(LOG_OK_T);", "$var(logok) = 0;")

// nextRoutes is route[NEXT_TRUNK] and route[DISPATCH_ALT], or nothing when no rule has several destinations.
func nextRoutes(c config.Config) string {
	if !listFailover(c) {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n# route[NEXT_TRUNK]: the next destination of the call's routing rule, when one cannot take the call before anything is sent.\n")
	b.WriteString("route[NEXT_TRUNK] {\n\t$var(rt) = $var(rn1);\n")
	for i := 1; i < routeSlots; i++ {
		fmt.Fprintf(&b, "\t$var(rn%d) = $var(rn%d);\n", i, i+1)
	}
	fmt.Fprintf(&b, "\t$var(rn%d) = \"\";\n", routeSlots)
	b.WriteString(dispatchInit(c))
	for _, t := range sortedTrunks(c) {
		if follows(c, t.Name) {
			b.WriteString(trunkBlock(c, t))
		}
	}
	b.WriteString("\tsl_send_reply(\"404\", \"No route\");\n\texit;\n}\n")

	// the setup alone: nothing moves on by itself and nothing answers the caller
	alone := c
	alone.Routing, alone.LoST = nil, nil
	b.WriteString("\n# route[DISPATCH_ALT]: in failure_route[MEDIA_FAIL], the setup of the destination $var(ovrt) for a call that was sent to another one ($ru is the caller's own).\n")
	b.WriteString("# $var(ovfno) = 1 when it would refuse the call. Nothing here answers the caller.\nroute[DISPATCH_ALT] {\n")
	b.WriteString(dispatchInit(c))
	b.WriteString("\t$avp(lrt) = $null;\n\t$var(ovpv) = 0;\n\t$var(retx) = 0;\n\t$var(lostcall) = 0;\n\t$var(ovfno) = 0;\n\t$var(rt) = $var(ovrt);\n")
	for _, t := range sortedTrunks(c) {
		if follows(c, t.Name) {
			// the setup of a trunk the list names is built without the lists, so its name check is put in by hand, ahead of its admission checks
			block := trunkBlock(alone, t)
			if gate := reachGateAlt(c, t, listHosts(c)); gate != "" {
				at := dynLine.FindStringIndex(block)
				block = block[:at[1]] + gate + block[at[1]:]
			}
			// a call to an emergency number goes on over a trunk's cap only where no destination is left after this one
			block = strings.ReplaceAll(block, "if (isflagset(5)) {", "if (isflagset(5) && "+lastDestinationInCall+") {")
			b.WriteString(passOver.Replace(overflowBlock(block)))
		}
	}
	b.WriteString("\t$var(ovfno) = 1;\n}\n")
	return b.String()
}

// listHosts are the host names (not addresses) of the destinations that a routing list passes over or ends on, in order and once each: the resolver script keeps
// only whether each resolves. A trunk with alternate addresses is chosen by the dispatcher and is left out.
func listHosts(c config.Config) []string {
	var out []string
	for _, t := range c.Trunks {
		if (leads(c, t.Name) || follows(c, t.Name)) && len(t.Alternates) == 0 && net.ParseIP(strings.Trim(config.CanonicalHost(t.Host), "[]")) == nil {
			out = append(out, config.CanonicalHost(t.Host))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// reachGate is what the setup of a destination of a routing list does first: a name that did not resolve at the last run of the resolver is not sent to (tm would
// answer the send with 478 and end the call, with no failure route to move it on), so the call goes to the next destination of its list. With none after it
// (the last of the list, or a call that has no list) the send is tried as before: a name the resolver could not look up is not proof that the call cannot
// be sent, and an emergency call is never refused on it. Nothing for a trunk no list names, an address, or a trunk with alternates.
func reachGate(c config.Config, t config.Trunk, listed []string) string {
	next := nextSnippet(c, t, "\t\t\t")
	if !reachable(t, listed) || next == "" { // the last of every list it is in: nothing to move on to (and Kamailio refuses an empty block)
		return ""
	}
	return fmt.Sprintf("\t\tif ($sht(dnsdest=>%s) == \"down\") {\n%s\t\t}\n", config.CanonicalHost(t.Host), next)
}

// reachGateAlt is the same in route[DISPATCH_ALT], where the destinations after this one are in the call ($dlg_var(rn1) was moved up before the setup).
func reachGateAlt(c config.Config, t config.Trunk, listed []string) string {
	if !reachable(t, listed) || !leads(c, t.Name) {
		return ""
	}
	return fmt.Sprintf("\t\tif ($sht(dnsdest=>%s) == \"down\" && $dlg_var(rn1) != $null) {\n\t\t\t$var(ovfno) = 1;\n\t\t\treturn;\n\t\t}\n", config.CanonicalHost(t.Host))
}

func reachable(t config.Trunk, listed []string) bool {
	return slices.Contains(listed, config.CanonicalHost(t.Host)) && len(t.Alternates) == 0
}
