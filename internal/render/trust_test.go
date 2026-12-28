// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// packet is what the conditions of the script's source tests read.
type packet struct {
	si, ri, pr string
	sp         int
	names      []string // the host names of proxy sets the source is an address of (table dnsby)
}

// evaluate reads a condition of the source tests: atoms joined by && and ||, with parentheses.
func evaluate(t *testing.T, cond string, p packet, tables string) bool {
	t.Helper()
	tokens := regexp.MustCompile(`&&|\|\||is_in_subnet\(\$si, "[^"]*"\)|\$sht\([^()]*(\([^()]*\))?[^()]*\) != \$null|\$[a-zA-Z]+ [=<>!]=? ("[^"]*"|\d+)|\(|\)`).FindAllString(cond, -1)
	if strings.ReplaceAll(strings.Join(tokens, ""), " ", "") != strings.ReplaceAll(cond, " ", "") {
		t.Fatalf("a condition this test does not know: %q", cond)
	}
	var or func() bool
	next := func() string {
		s := tokens[0]
		tokens = tokens[1:]
		return s
	}
	atom := func() bool {
		a := next()
		if a == "(" {
			v := or()
			next()
			return v
		}
		if strings.HasPrefix(a, "is_in_subnet") {
			return netip.MustParsePrefix(strings.Split(a, `"`)[1]).Contains(netip.MustParseAddr(p.si))
		}
		if name, ok := strings.CutPrefix(a, "$sht(dnsby=>"); ok {
			name, _, _ = strings.Cut(name, "::$si")
			return slices.Contains(p.names, name)
		}
		if strings.HasPrefix(a, "$sht(") {
			switch {
			case strings.HasPrefix(a, "$sht(trusted=>$si)"):
				return strings.Contains(tables, "$sht(trusted=>"+p.si+") = 1;")
			case strings.HasPrefix(a, "$sht(emergsrc=>$si)"):
				return strings.Contains(tables, "$sht(emergsrc=>"+p.si+") = 1;")
			case strings.HasPrefix(a, "$sht(dnstrusted=>$si)"):
				return false
			case strings.HasPrefix(a, "$sht(trusted=>$var(sk))"):
				return strings.Contains(tables, "$sht(trusted=>"+p.si+"@"+p.ri+") = 1;")
			case strings.HasPrefix(a, "$sht(emergsrc=>$var(sk))"):
				return strings.Contains(tables, "$sht(emergsrc=>"+p.si+"@"+p.ri+") = 1;")
			}
			t.Fatalf("a table this test does not know: %q", a)
		}
		f := strings.SplitN(a, " ", 3)
		have := map[string]string{"$si": p.si, "$Ri": p.ri, "$pr": p.pr, "$sp": strconv.Itoa(p.sp)}[f[0]]
		want := strings.Trim(f[2], `"`)
		n, _ := strconv.Atoi(want)
		switch f[1] {
		case "==":
			return have == want
		case ">=":
			return p.sp >= n
		case "<=":
			return p.sp <= n
		}
		t.Fatalf("an operator this test does not know: %q", a)
		return false
	}
	and := func() bool {
		v := atom()
		for len(tokens) > 0 && tokens[0] == "&&" {
			next()
			w := atom()
			v = v && w
		}
		return v
	}
	or = func() bool {
		v := and()
		for len(tokens) > 0 && tokens[0] == "||" {
			next()
			w := and()
			v = v || w
		}
		return v
	}
	return or()
}

// verdictOf plays the tests of a route: the first `if` whose body sets the variable and whose condition holds.
func verdictOf(t *testing.T, script, route, variable string, p packet) bool {
	t.Helper()
	body := between(script, "route["+route+"] {", "\n}\n")
	if body == "" {
		t.Fatalf("no route[%s]", route)
	}
	for _, m := range regexp.MustCompile(`(?m)^\t+if \((.*)\) \{\n\t+\$var\(`+variable+`\) = 1;`).FindAllStringSubmatch(body, -1) {
		if evaluate(t, m[1], p, script) {
			return true
		}
	}
	return false
}

func memberConfig(listeners ...string) config.Config {
	c := base()
	c.Trunks = []config.Trunk{
		{Name: "carrier-a", Host: "203.0.113.5", Port: 5060, Transport: "udp", ProxySets: []string{"nodes"}},
		{Name: "other", Host: "203.0.113.6", Port: 5060, Transport: "udp"},
	}
	c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}, {Name: "o", Prefix: "2", Trunk: "other"}}
	c.ProxySets = []config.ProxySet{{Name: "nodes", Elements: []config.ProxyElement{
		{Address: "198.51.100.7"},
		{Address: "198.51.101.0/24", Ports: []string{"5060", "6000-6010"}, Protocols: []string{"sip-udp", "sip-tcp"}},
		{Address: "Sip.Carrier.example", Ports: []string{"5061"}},
		{Address: "198.51.102.9", Protocols: []string{"rtp"}},
	}}}
	return c
}

func scriptOf(t *testing.T, c config.Config) (string, Files) {
	t.Helper()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	f := mustRender(t, c)
	return f["kamailio.cfg"] + f["routes.cfg"], f
}

var memberPackets = []struct {
	name string
	p    packet
	want bool
}{
	{"a plain member, any port and transport", packet{si: "198.51.100.7", pr: "tls", sp: 40000}, true},
	{"a network member on its UDP port", packet{si: "198.51.101.3", pr: "udp", sp: 5060}, true},
	{"and in its range", packet{si: "198.51.101.3", pr: "udp", sp: 6010}, true},
	{"and outside it", packet{si: "198.51.101.3", pr: "udp", sp: 6011}, false},
	{"a TCP connection comes from any port", packet{si: "198.51.101.3", pr: "tcp", sp: 40000}, true},
	{"a transport it does not have", packet{si: "198.51.101.3", pr: "tls", sp: 5060}, false},
	{"a name on its port", packet{si: "192.0.2.200", pr: "udp", sp: 5061, names: []string{"sip.carrier.example"}}, true},
	{"a name on another UDP port", packet{si: "192.0.2.200", pr: "udp", sp: 5060, names: []string{"sip.carrier.example"}}, false},
	{"a name over TLS from any port", packet{si: "192.0.2.200", pr: "tls", sp: 5060, names: []string{"sip.carrier.example"}}, true},
	{"an address the name does not have", packet{si: "192.0.2.201", pr: "udp", sp: 5061}, false},
	{"a member for media only sends no SIP", packet{si: "198.51.102.9", pr: "udp", sp: 5060}, false},
	{"a stranger", packet{si: "192.0.2.66", pr: "udp", sp: 5060}, false},
}

func TestMembersOfAProxySetAreTrustedSources(t *testing.T) {
	script, _ := scriptOf(t, memberConfig())
	for _, k := range memberPackets {
		if got := verdictOf(t, script, "SRC_TRUSTED", "trusted", k.p); got != k.want {
			t.Errorf("SRC_TRUSTED, %s: %v", k.name, got)
		}
		src := between(script, `if ($dlg_var(trunk_id) == "carrier-a") {`, "\n\t}\n")
		got := false
		for _, m := range regexp.MustCompile(`(?m)^\t\tif \((.*)\) \{\n\t\t\t\$var\(trunksrc\) = 1;`).FindAllStringSubmatch(src, -1) {
			got = got || evaluate(t, m[1], k.p, script)
		}
		if got != k.want {
			t.Errorf("TRUNK_SOURCE, %s: %v", k.name, got)
		}
		if other := between(script, `if ($dlg_var(trunk_id) == "other") {`, "\n\t}\n"); strings.Contains(other, "198.51.") {
			t.Error("a member of one trunk is taken for another:", other)
		}
	}
}

// The members of a trunk are bound to its listener like its own addresses.
func TestMembersAreBoundToTheTrunksListener(t *testing.T) {
	c := memberConfig()
	c.Listen.Addresses = []string{"192.0.2.20"}
	script, _ := scriptOf(t, c)
	for _, k := range memberPackets {
		for ri, want := range map[string]bool{"192.0.2.10": k.want, "192.0.2.20": false} {
			p := k.p
			p.ri = ri
			if got := verdictOf(t, script, "SRC_TRUSTED", "trusted", p); got != want {
				t.Errorf("%s on %s: %v", k.name, ri, got)
			}
		}
	}
}

func TestMembersMarkEmergencyCallsAsTheTrunkDoes(t *testing.T) {
	c := memberConfig()
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	script, _ := scriptOf(t, c)
	for name, want := range map[string]struct {
		p    packet
		want bool
	}{
		"plain":        {packet{si: "198.51.100.7", pr: "udp", sp: 1}, true},
		"network":      {packet{si: "198.51.101.3", pr: "udp", sp: 5060}, true},
		"wrong port":   {packet{si: "198.51.101.3", pr: "udp", sp: 1}, false},
		"a host name":  {packet{si: "192.0.2.200", pr: "tls", sp: 1, names: []string{"sip.carrier.example"}}, false},
		"media member": {packet{si: "198.51.102.9", pr: "udp", sp: 1}, false},
	} {
		if got := verdictOf(t, script, "EMERG_SRC", "esrc", want.p); got != want.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestACallFromAMemberIsTheTrunks(t *testing.T) {
	c := memberConfig()
	c.Trunks[0].MediaSource = config.MediaSourceSignalled
	c.Routing = []config.RoutingRule{{Name: "from-a", Pattern: "3*", FromTrunks: []string{"carrier-a"}, To: []string{"other"}}}
	script, _ := scriptOf(t, c)
	for _, route := range []string{"SRC_GROUP", "MEDIA_CALLER"} {
		body := between(script, "route["+route+"] {", "\n}\n")
		var cond string
		for _, m := range regexp.MustCompile(`(?m)^\tif \((.*)\) \{\n\t\t\$var\((grpt\) = "carrier-a|csrc\) = "endpoint)`).FindAllStringSubmatch(body, -1) {
			cond = m[1]
		}
		if cond == "" {
			t.Fatalf("no test for the trunk in %s:\n%s", route, body)
		}
		for _, k := range memberPackets {
			// an address a host name resolved to never says which trunk a call is from: names move, and another trunk may answer from the same address
			want := k.want && k.p.names == nil
			if got := evaluate(t, cond, k.p, script); got != want {
				t.Errorf("%s, %s: %v", route, k.name, got)
			}
		}
	}
}

func TestTheResolverBindsTheNamesOfProxySets(t *testing.T) {
	script, files := scriptOf(t, memberConfig())
	if !strings.Contains(files["osbc-dns.json"], `"bind": [`) || !strings.Contains(files["osbc-dns.json"], `"sip.carrier.example"`) {
		t.Error(files["osbc-dns.json"])
	}
	// a member's name is not trusted for anything but through its own tests, which have its ports and protocols
	if strings.Contains(between(files["osbc-dns.json"], `"trust"`, "]"), "sip.carrier.example") {
		t.Error("the name is trusted for every port and protocol")
	}
	for _, want := range []string{`modparam("htable", "htable", "dnsby=>`, `if ($var(dkl) =~ "^b[|]") {`, "route(DNS_KNOWN);"} {
		if !strings.Contains(script, want) {
			t.Error("missing", want)
		}
	}
	// without proxy sets nothing of this is written
	c := base()
	plain, pf := scriptOf(t, c)
	if strings.Contains(plain, "dnsby") || strings.Contains(pf["osbc-dns.json"], "bind") {
		t.Error("the table of proxy names is written without proxy sets")
	}
}

func TestMSRPLetsTheMembersThatAreOneAddressConnect(t *testing.T) {
	c := msrpRenderConfig()
	c.ProxySets = []config.ProxySet{{Name: "nodes", Elements: []config.ProxyElement{{Address: "198.51.100.7"}, {Address: "198.51.101.0/24"}, {Address: "sip.carrier.example"}}}}
	c.Trunks[0].ProxySets = []string{"nodes"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	f := msrpFiles(t, c)
	script := f["kamailio.cfg"] + f["routes.cfg"]
	if !strings.Contains(script, `$var(msrpallow) = "203.0.113.5,198.51.100.7";`) {
		t.Error(between(script, `if ($var(rt) =~ "^carrier-a$") {`, "\n\t}\n"))
	}
}

// With a choice for the other callers, a caller known by a name of a proxy set gets none: a guess could silence it.
func TestACallerFromANameOfAProxySetGetsNoChoice(t *testing.T) {
	c := memberConfig()
	c.Trunks[1].Host = "203.0.113.6"
	c.Security.MediaSource = config.MediaSourceSignalled
	script, _ := scriptOf(t, c)
	body := between(script, "route[MEDIA_CALLER] {", "\n}\n")
	if !strings.Contains(body, "if ($sht(dnsby=>sip.carrier.example::$si) != $null) {\n\t\t$var(csrc) = \"\";") {
		t.Error(body)
	}
}
