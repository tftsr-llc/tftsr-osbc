// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// keepPlan is what osbc-keepcalls has to make for this script before it starts (docs/KEEP-CALLS.md).
func keepPlan(c config.Config, d mainData) keepcalls.Plan {
	p := keepcalls.Plan{Licensed: licenseProfile, Topology: d.Topology, Record: d.Record, I3: d.I3ElementID != "", Pair: d.DMQ, Memory: c.Security.Limits.SharedMemory(),
		MaxCall: d.MaxCall, Refer: d.Refer}
	unused := unusedCallVars(d)
	for _, v := range callVars {
		if unused[v] {
			v = ""
		}
		p.CallState = append(p.CallState, v)
	}
	for _, t := range c.Trunks {
		p.All = append(p.All, keepcalls.Configured{Name: t.Name, Learned: len(sourcesOf(t)) == 0, Media: config.MediaSourceFlags(t.MediaSource), Dests: destsOf(c, t)})
	}
	for i, t := range cappedTrunks(c) {
		p.Trunks = append(p.Trunks, keepcalls.Trunk{Name: t.Name, Number: i + 1, Profile: capProfile(c, t)})
	}
	for _, t := range tlsTrunks(c) {
		p.TLSCallers = append(p.TLSCallers, tlsCallerAddrs(t)...)
	}
	if c.CDR.On() {
		p.Rows = append(p.Rows, cdrKept...)
	}
	if d.Record {
		p.Rows = append(p.Rows, codecsKept...)
	}
	if LocalRelay(c) {
		p.Relay = strings.TrimPrefix(c.RTPEngine.Socket, "udp:") // the same address on TCP (rtpengineConf)
	}
	return p
}

// codecsKept are the rows of recc, the codecs each side of a recorded call declared (route[REC_SET]).
var codecsKept = []keepcalls.VarRow{{Table: "recc", After: "|c", Var: "rcc"}, {Table: "recc", After: "|t", Var: "rct"}}

// keepTable is the parameters that load one of the tables of the kept calls. The htable module has one database for all its tables, the folder of the routes, so
// the table is named by its path from there.
func keepTable(name string) string {
	rel, err := filepath.Rel(RoutesDBDir, keepcalls.StateDir)
	if err != nil {
		panic(err) // two absolute constants
	}
	return fmt.Sprintf("dbmode=0;dbtable=%s/%s;", rel, name)
}

// addrTrustedRoute is route[SRC_TRUSTED] for an address that is not the packet's: the tables, the networks and the members of proxy sets, by address alone. The
// explicit classification rules, which read the packet, are not in it.
func addrTrustedRoute(plan config.Plan, nets []string, multi bool) string {
	var b strings.Builder
	b.WriteString("\n# $var(trusted) = 1 when $var(was) is a trunk address, in the allowed list, or an address a trusted host name resolved to.\nroute[ADDR_TRUSTED] {\n\t$var(trusted) = 0;\n")
	test := func(cond string) {
		fmt.Fprintf(&b, "\tif (%s) {\n\t\t$var(trusted) = 1;\n\t\treturn;\n\t}\n", cond)
	}
	test("$sht(trusted=>$var(was)) != $null")
	if multi {
		b.WriteString("\t$var(sk) = $var(was) + \"@\" + $dlg_var(cri);\n")
		test("$sht(trusted=>$var(sk)) != $null")
	}
	if len(plan.Hosts()) > 0 {
		test("$sht(dnstrusted=>$var(was)) != $null")
	}
	for _, n := range nets {
		test(fmt.Sprintf("is_in_subnet($var(was), \"%s\")", n))
	}
	for _, r := range plan.Classification {
		for _, m := range r.Members {
			if m.Plain() {
				continue
			}
			cond := sourceCond(m, source{addr: "$var(was)"})
			if r.Local != "" {
				cond = fmt.Sprintf("$dlg_var(cri) == \"%s\" && %s", r.Local, cond)
			}
			test(cond)
		}
	}
	b.WriteString("}\n")
	return b.String()
}

// destsOf is keepcalls.Configured.Dests of a trunk.
func destsOf(c config.Config, t config.Trunk) []string {
	hosts := []string{t.Host}
	for _, a := range c.WithDestinations(t).Alternates {
		hosts = append(hosts, a.Host)
	}
	for i, h := range hosts {
		hosts[i] = strings.ToLower(config.CanonicalHost(h))
	}
	return hosts
}

// keptTrustRoute is route[KEPT_TRUST]: $var(kt) = 1 when both sides of a call that was brought back are still trusted. The side the call was sent to is asked
// as its trunk (was_ip is not set where the address is learned, not written); the caller as any source.
func keptTrustRoute(c config.Config, trunks map[string]config.Trunk, names []string) string {
	var b strings.Builder
	b.WriteString("\n# route[KEPT_TRUST]: $var(kt) = 1 when the configuration that runs trusts both sides of a call that was brought back.\nroute[KEPT_TRUST] {\n")
	// kdest: "ok" when the trunk still sends calls to where this one was sent, "gone" when not (keepcalls.Plan.reconfigured)
	b.WriteString("\t$var(kt) = 1;\n\tif ($dlg_var(was_ip) == $null && $dlg_var(kdest) == \"gone\") {\n\t\t$var(kt) = 0;\n\t}\n\tif ($dlg_var(was_ip) != $null && $dlg_var(kdest) != \"ok\") {\n\t\t$var(kt) = 0;\n\t\t$var(known) = 0;\n\t\t$var(was) = $dlg_var(was_ip);\n")
	for _, n := range names {
		tests := trunkTests(c, trunks[n], source{addr: "$var(was)"})
		if len(tests) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\t\tif ($dlg_var(trunk_id) == \"%s\") {\n\t\t\t$var(known) = 1;\n", n)
		for _, cond := range tests {
			fmt.Fprintf(&b, "\t\t\tif (%s) {\n\t\t\t\t$var(kt) = 1;\n\t\t\t}\n", cond)
		}
		b.WriteString("\t\t}\n")
	}
	b.WriteString("\t\tif ($var(known) == 0) { # a trunk of another name, or none\n\t\t\troute(ADDR_TRUSTED);\n\t\t\t$var(kt) = $var(trusted);\n\t\t}\n\t}\n")
	b.WriteString("\tif ($var(kt) != 1) {\n\t\treturn;\n\t}\n\tif ($ft == $dlg(from_tag)) {\n\t\troute(SRC_TRUSTED);\n\t\t$var(kt) = $var(trusted);\n")
	if c.UsesMediaSource() {
		// the words of the caller's side are of the configuration that runs, for the offer in hand
		b.WriteString("\t\troute(MEDIA_CALLER);\n\t\t$dlg_var(csrc) = $var(csrc);\n")
	}
	b.WriteString("\t\treturn;\n\t}\n\t$var(was) = $dlg_var(caller_ip);\n\troute(ADDR_TRUSTED);\n\t$var(kt) = $var(trusted);\n}\n")
	return b.String()
}
