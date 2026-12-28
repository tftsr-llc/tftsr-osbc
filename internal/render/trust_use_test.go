// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// Everything that asks which trunk a source is must know the members of the trunk's proxy sets, not only the source checks.

// asPacket writes a test of a stored or other address as one of the packet's source, for evaluate.
var asPacket = strings.NewReplacer("$dlg_var(caller_ip)", "$si", "$var(bip)", "$si", "$var(tra)", "$si", "$dlg_var(cri)", "$Ri", "$var(bcri)", "$Ri")

// The sources that are members of the set of memberConfig: a single address, one in a network, one a name resolved to.
var memberSources = []struct {
	name string
	p    packet
	want bool
}{
	{"a plain member", packet{si: "198.51.100.7", pr: "udp", sp: 5060}, true},
	{"a network member", packet{si: "198.51.101.3", pr: "udp", sp: 5060}, true},
	{"a name", packet{si: "192.0.2.200", pr: "udp", sp: 5061, names: []string{"sip.carrier.example"}}, true},
	{"a stranger", packet{si: "192.0.2.66", pr: "udp", sp: 5060}, false},
}

// anyHolds says whether one of the conditions that the expression finds (in its first group) holds for the packet.
func anyHolds(t *testing.T, body, expr string, p packet, script string) bool {
	t.Helper()
	for _, m := range regexp.MustCompile(expr).FindAllStringSubmatch(body, -1) {
		if evaluate(t, asPacket.Replace(m[1]), p, script) {
			return true
		}
	}
	return false
}

func TestRecordsTraceAndForkingKnowTheMembers(t *testing.T) {
	script, _ := scriptOf(t, memberConfig())
	for _, k := range memberSources {
		cdr := between(script, "route[CDR_SRC] {", "\n}\n")
		if got := anyHolds(t, cdr, `if \((?:\$var\(cdr_ing\) == "" && )?(.*)\) \{\n\t\t\$var\(cdr_ing\) = "carrier-a";`, k.p, script); got != k.want {
			t.Errorf("CDR_SRC, %s: %v", k.name, got)
		}
		tr := between(script, "route[TRACE_TRUNK] {", "\n}\n")
		if got := anyHolds(t, tr, `if \((.*) && \$sht\(trace=>value\) == "carrier-a"\)`, k.p, script); got != k.want {
			t.Errorf("TRACE_TRUNK, %s: %v", k.name, got)
		}
	}
}

func TestI3KnowsTheMembers(t *testing.T) {
	c := i3RenderConfig()
	c.ProxySets = memberConfig().ProxySets
	c.Trunks[0].ProxySets = []string{"nodes"}
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureLoST))
	if err != nil {
		t.Fatal(err)
	}
	script := f["kamailio.cfg"] + f["routes.cfg"]
	for _, k := range memberSources {
		if got := verdictOf(t, script, "I3_SOURCE", "i3s", k.p); got != k.want {
			t.Errorf("I3_SOURCE, %s: %v", k.name, got)
		}
	}
}

// transferConfig is memberConfig where carrier-a passes transfers on.
func transferConfig() config.Config {
	c := memberConfig()
	c.Trunks[0].Refer = config.ReferPass
	return c
}

func TestAMemberAsksForATransferAsItsTrunkDoes(t *testing.T) {
	c := transferConfig()
	c.Trunks[0].ReferTo = config.ReferToPeer
	script, _ := scriptOf(t, c)
	may := between(script, "route[REFER_MAY] {", "\n}\n")
	gate := between(script, "route[REFER_GATE] {", "\n}\n")
	replaced := between(script, "route[REFER_REPLACED] {", "\n}\n")
	side := between(script, "route[REFER_SIDE] {", "\n}\n")
	keep := between(script, "route[XFER_KEEP] {", "\n}\n")
	for _, k := range memberSources {
		for name, got := range map[string]bool{
			"REFER_MAY":     anyHolds(t, may, `if \((.*)\) \{\n\t\t\t\$var\(rok\) = 1;`, k.p, script),
			"refer_to peer": anyHolds(t, gate, `if \(\$var\(rask\) == 1 && (.*)\) \{\n\t\t\$var\(rpok\) = 1;`, k.p, script),
			"its own call":  anyHolds(t, replaced, `if \(\(\$var\(rc\) == 0 && \$dlg_var\(trunk_id\) =~ "\^carrier-a\$"\) \|\| \(\$var\(rc\) == 1 && \((.*)\)\)\) \{`, k.p, script),
			"REFER_SIDE":    anyHolds(t, side, `if \((.*)\) \{\n\t\tif \(\$var\(xto\) == "" \|\| \$var\(xto\) == "carrier-a"\)`, k.p, script),
			"XFER_KEEP":     anyHolds(t, keep, `if \((\$dlg_var\(caller_ip\).*|is_in_subnet.*|\$sht\(dnsby.*|\(.*)\) \{\n(?:\t\t\t\$var\(xfirst\) = 0;\n\t\t\tif \(\$var\(xside\) =~ "\^a:"\) \{\n)?\t+\$var\(xside\) = "g:carrier-a";`, k.p, script),
		} {
			if got != k.want {
				t.Errorf("%s, %s: %v", name, k.name, got)
			}
		}
	}
}

// A set never widens who may transfer: a trunk that does not pass transfers has its say over the addresses of its members too.
func TestAMemberOfATrunkThatRefusesTransfersVetoes(t *testing.T) {
	c := transferConfig()
	c.Trunks[0].ReferTo = config.ReferToPeer
	c.ProxySets = append(c.ProxySets, config.ProxySet{Name: "shared", Elements: []config.ProxyElement{{Address: "203.0.113.5"}, {Address: "203.0.113.0/28"}}})
	c.Trunks[1].ProxySets = []string{"shared"}
	script, _ := scriptOf(t, c)
	p := packet{si: "203.0.113.5", pr: "udp", sp: 5060}
	may := between(script, "route[REFER_MAY] {", "\n}\n")
	if !anyHolds(t, may, `if \((.*)\) \{\n\t\t\t\$var\(rno\) = 1;`, p, script) {
		t.Error("no veto on the transfer")
	}
	gate := between(script, "route[REFER_GATE] {", "\n}\n")
	if !anyHolds(t, gate, `if \(\$var\(rask\) == 1 && (.*)\) \{\n\t\t\$var\(rpno\) = 1;`, p, script) {
		t.Error("no veto on refer_to peer")
	}
}

// The transfer call may come from another address of the side than the REFER went to: from anywhere in a network, or from what a name resolves to.
func TestATransferCallFromAMemberOfANetworkOrNameIsExpected(t *testing.T) {
	script, _ := scriptOf(t, transferConfig())
	keep := between(script, "route[XFER_KEEP] {", "\n}\n")
	if !strings.Contains(keep, "$sht(xfer=>p|s:carrier-a|$var(xkey)) = $var(xside);") {
		t.Fatalf("the side is not noted by its name:\n%s", keep)
	}
	take := between(script, "route[XFER_TAKE] {", "\n}\n")
	var found []string
	for _, k := range memberSources[1:] {
		if anyHolds(t, take, `if \(\$sht\(xfer=>p\|\$var\(xk\)\) == \$null && \((.*)\)\) \{\n\t\t\$var\(xk\) = "s:carrier-a`, k.p, script) != k.want {
			found = append(found, k.name)
		}
	}
	if len(found) > 0 {
		t.Error("XFER_TAKE:", found)
	}
	// without proxy sets there is nothing of it
	c := base()
	c.Trunks[0].Refer = config.ReferPass
	plain, _ := scriptOf(t, c)
	if strings.Contains(plain, "p|s:") || strings.Contains(plain, `$var(xk) = "s:`) {
		t.Error("written without proxy sets")
	}
}

// Trunks whose members overlap are one side of a transfer.
func TestTrunksWithOverlappingMembersAreOneSide(t *testing.T) {
	c := transferConfig()
	c.ProxySets = append(c.ProxySets, config.ProxySet{Name: "inner", Elements: []config.ProxyElement{{Address: "198.51.101.3"}}})
	c.Trunks[1].ProxySets = []string{"inner"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	g := sideGroups(c, func(_ config.Trunk, a string) string { return a })
	if g["carrier-a"] == "" || g["carrier-a"] != g["other"] {
		t.Error(g)
	}
	if !slices.Contains([]string{"carrier-a", "other"}, g["other"]) {
		t.Error(g)
	}
}

// awaited is the table xfer as far as route[XFER_KEEP] sees it: what each noted address or name leads to, and the sides that have a token pending.
type awaited struct {
	noted   map[string]string
	pending map[string]bool
}

// keepFor plays the caller's side of route[XFER_KEEP] for a caller at the packet's address, then files the token as route[XFER_ADD] does, under $var(xside) as
// it is at the end. It returns that side. route[XFER_NOTE] is played here as written there: what is not the caller's first side keeps what leads to a pending token.
func keepFor(t *testing.T, script string, p packet, table *awaited) string {
	t.Helper()
	if table.noted == nil {
		table.noted, table.pending = map[string]string{}, map[string]bool{}
	}
	body := between(script, "route[XFER_KEEP] {", "\n\t} else {")
	side, first, key := "", false, ""
	skip := 0 // how deep inside a block whose condition does not hold
	for _, line := range strings.Split(body, "\n")[1:] {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "if ($var(rc) == 0)"):
		case line == "}":
			skip = max(0, skip-1)
		case strings.HasPrefix(line, "if ("):
			cond := strings.TrimSuffix(strings.TrimPrefix(line, "if ("), ") {")
			switch {
			case skip > 0:
				skip++
			case cond == `$var(xside) =~ "^a:"`:
				if !strings.HasPrefix(side, "a:") {
					skip++
				}
			case !evaluate(t, asPacket.Replace(cond), p, script):
				skip++
			}
		case skip > 0:
		case line == `$var(xside) = "a:" + $dlg_var(caller_ip);`:
			side = "a:" + p.si
		case strings.HasPrefix(line, `$var(xside) = "`):
			side = strings.Split(line, `"`)[1]
		case line == "$var(xfirst) = 0;":
			first = false
		case line == "$var(xfirst) = 1;":
			first = true
		case strings.HasPrefix(line, `$var(xp) = "`):
			key = strings.Split(line, `|"`)[0][len(`$var(xp) = "`):]
		case line == "route(XFER_NOTE);":
			if o, ok := table.noted[key]; first || !ok || !table.pending[o] {
				table.noted[key] = side
			}
		case strings.HasPrefix(line, "$sht(xfer=>p|") && strings.HasSuffix(line, "|$var(xkey)) = $var(xside);"):
			k := strings.TrimSuffix(strings.TrimPrefix(line, "$sht(xfer=>p|"), "|$var(xkey)) = $var(xside);")
			table.noted[strings.ReplaceAll(k, "$dlg_var(caller_ip)", p.si)] = side
		default:
			t.Fatalf("a statement this test does not know: %q", line)
		}
	}
	table.pending[side] = true
	return side
}

// oneElement is a configuration where the trunk that passes transfers is known by a host name, and another trunk has one member.
func oneElement(address string) config.Config {
	c := transferConfig()
	c.Trunks[0] = config.Trunk{Name: "carrier-a", Host: "psap.example", Port: 5060, Transport: "udp", Refer: config.ReferPass}
	c.Trunks[1].ProxySets = []string{"nodes"}
	c.ProxySets = []config.ProxySet{{Name: "nodes", Elements: []config.ProxyElement{{Address: address}}}}
	return c
}

// The transfer call of a caller at a member comes from the caller's address: it must lead to the side the token is filed under.
func TestTheCallersAddressLeadsToTheTransferCall(t *testing.T) {
	for name, k := range map[string]struct {
		element string
		p       packet
	}{
		"a network":   {"198.51.101.0/24", packet{si: "198.51.101.3", pr: "udp", sp: 5060}},
		"a host name": {"sip.carrier.example", packet{si: "192.0.2.200", pr: "udp", sp: 5060, names: []string{"sip.carrier.example"}}},
	} {
		script, _ := scriptOf(t, oneElement(k.element))
		var table awaited
		side := keepFor(t, script, k.p, &table)
		noted := table.noted
		if side != "g:other" || noted[k.p.si] != side || noted["s:other"] != side {
			t.Errorf("%s: filed under %q, noted %q", name, side, noted)
		}
	}
}

// A caller that two sides can be (a name of one resolves into a network of the other): there is one token, and everything noted leads to it.
func TestACallerOfTwoSidesHasOneToken(t *testing.T) {
	c := oneElement("sip.carrier.example")
	c.Trunks = append(c.Trunks, config.Trunk{Name: "wide", Host: "203.0.113.7", Port: 5060, Transport: "udp", ProxySets: []string{"net"}})
	c.ProxySets = append(c.ProxySets, config.ProxySet{Name: "net", Elements: []config.ProxyElement{{Address: "198.51.101.0/24"}}})
	script, _ := scriptOf(t, c)
	var table awaited
	side := keepFor(t, script, packet{si: "198.51.101.3", pr: "udp", sp: 5060, names: []string{"sip.carrier.example"}}, &table)
	noted := table.noted
	for _, k := range []string{"198.51.101.3", "s:other", "s:wide", "203.0.113.7", "203.0.113.6"} {
		if noted[k] != side || !strings.HasPrefix(side, "g:") {
			t.Errorf("filed under %q, but %q leads to %q", side, k, noted[k])
		}
	}
}

// Two transfers to one number may be pending: that of a caller of two sides does not take over what leads to the earlier one's token on its second side.
func TestAPendingTransferOfTheSecondSideKeepsItsToken(t *testing.T) {
	c := oneElement("sip.carrier.example")
	c.Trunks = append(c.Trunks, config.Trunk{Name: "wide", Host: "203.0.113.7", Port: 5060, Transport: "udp", ProxySets: []string{"net"}})
	c.ProxySets = append(c.ProxySets, config.ProxySet{Name: "net", Elements: []config.ProxyElement{{Address: "198.51.101.0/24"}}})
	script, _ := scriptOf(t, c)
	var table awaited
	b := keepFor(t, script, packet{si: "203.0.113.7", pr: "udp", sp: 5060}, &table)
	a := keepFor(t, script, packet{si: "198.51.101.3", pr: "udp", sp: 5060, names: []string{"sip.carrier.example"}}, &table)
	if a == b {
		t.Fatalf("both filed under %q", a)
	}
	for k, want := range map[string]string{"203.0.113.7": b, "s:wide": b, "198.51.101.3": a, "s:other": a} {
		if table.noted[k] != want {
			t.Errorf("%q leads to %q, want %q", k, table.noted[k], want)
		}
	}
	note := between(script, "route[XFER_NOTE] {", "\n}\n")
	for _, w := range []string{"if ($var(xfirst) != 1 && $sht(xfer=>p|$var(xp)) != $null) {", "route(XFER_PRUNE);", `if ($var(xl) != ".") {`, "$sht(xfer=>p|$var(xp)) = $var(xside);"} {
		if !strings.Contains(note, w) {
			t.Errorf("route[XFER_NOTE] lacks %q", w)
		}
	}
}
