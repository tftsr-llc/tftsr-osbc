// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// randomConfig is a configuration with 2 to 4 trunks and whatever decides where their emergency calls go. It may be invalid: the caller drops those.
func randomConfig(r *rand.Rand) Config {
	c := three()
	c.Trunks, c.Routes, c.Routing = nil, nil, nil
	names := []string{"a", "b", "c", "d"}[:2+r.IntN(3)]
	some := func(from []string, p float64) []string {
		var out []string
		for _, i := range r.Perm(len(from)) {
			if r.Float64() < p {
				out = append(out, from[i])
			}
		}
		return out
	}
	if r.IntN(5) == 0 {
		c.Listen.Addresses = []string{"192.0.2.12"}
	}
	addr := func() string { return fmt.Sprintf("203.0.113.%d", 1+r.IntN(12)) }
	for _, n := range names {
		t := Trunk{Name: n, Host: addr(), Port: 5060, Transport: "udp"}
		switch r.IntN(6) {
		case 0:
			t.Host = n + ".example.com"
		case 1:
			t.Host, t.Sources = n+".example.com", []string{addr()}
		case 2:
			t.Sources = []string{t.Host, addr()}
		}
		if r.IntN(6) == 0 {
			t.AllowedCodecs = []string{"PCMU"}
		}
		if len(c.Listen.Addresses) > 0 && r.IntN(2) == 0 {
			t.LocalAddress = "192.0.2.12"
		}
		c.Trunks = append(c.Trunks, t)
	}
	if r.IntN(2) == 0 {
		c.Emergency = &Emergency{Numbers: [][]string{nil, {"911"}, {"911", "9110"}, {"112"}}[r.IntN(4)]}
		if r.IntN(3) == 0 {
			c.LoST = &LoST{Servers: []string{"http://ecrf.example.com/lost"}, InsecureHTTP: true, DefaultTrunk: names[r.IntN(len(names))]}
			if r.IntN(2) == 0 {
				c.Trunks[r.IntN(len(names))].EmergencyByRules = true
			}
		}
	}
	var allow []string
	for i := range r.IntN(4) {
		cr := ClassificationRule{Name: fmt.Sprintf("k%d", i), Action: ClassAllow}
		cr.Sources = [][]string{{addr()}, {addr(), "198.51.100.7"}, {"203.0.113.0/30"}, {"203.0.113.0/28"}}[r.IntN(4)]
		if r.IntN(5) == 0 {
			cr.Action = ClassReject
		} else {
			allow = append(allow, cr.Name)
		}
		if r.IntN(4) == 0 {
			cr.Transport = []string{"udp", "tcp"}[r.IntN(2)]
		}
		if r.IntN(6) == 0 {
			cr.LocalAddress = c.Listen.All()[r.IntN(len(c.Listen.All()))]
		}
		c.Classification = append(c.Classification, cr)
	}
	for i := range r.IntN(3) {
		c.Routes = append(c.Routes, Route{Name: fmt.Sprintf("r%d", i), Prefix: []string{"1", "9", "911", "112", "44"}[r.IntN(5)], Trunk: names[r.IntN(len(names))]})
	}
	for i := range r.IntN(5) {
		rr := RoutingRule{Name: fmt.Sprintf("p%d", i), Prefix: []string{"", "", "1555", "9", "911", "911", "112"}[r.IntN(7)], To: some(names, 0.4)}
		if len(rr.To) == 0 {
			rr.To = []string{names[r.IntN(len(names))]}
		}
		if r.IntN(5) == 0 {
			rr.Prefix, rr.Pattern = "", []string{"911", "911*", "[2-9]11", "91x"}[r.IntN(4)]
		}
		if r.IntN(3) > 0 {
			rr.FromTrunks = some(names, 0.4)
		}
		if r.IntN(3) == 0 {
			rr.FromRules = some(allow, 0.5)
		}
		if len(rr.To) > 1 && r.IntN(4) == 0 {
			rr.Mode = RoutingParallel
		} else if len(rr.To) > 1 && r.IntN(4) == 0 {
			rr.FailoverOn = []int{503}
		}
		c.Routing = append(c.Routing, rr)
	}
	return c
}

// aCall is where a call comes from: an address ("" is one nobody wrote down) and the classification rule that admits it, if one does.
type aCall struct{ src, class string }

// callsFrom are the calls a trunk can send that are not refused, one by one: from each address, over each transport, at its own listener (with anyLink at each).
func callsFrom(c Config, from Trunk, anyLink bool) []aCall {
	sources := from.StaticAddresses()
	if len(sources) == 0 {
		sources = []string{""}
	}
	transports := []string{"udp", "tcp"}
	if anyLink {
		transports = append(transports, "tls") // rules for the two others may leave a third, whether or not there is a listener for it
	}
	var out []aCall
	for _, src := range sources {
		for _, transport := range transports {
			for _, local := range c.Listen.All() {
				if !anyLink && src != "" && len(c.Listen.All()) > 1 && local != from.Local(c.Listen) {
					continue // not the trunk's own link: its address proves nothing there
				}
				i := slices.IndexFunc(c.Classification, func(k ClassificationRule) bool {
					return (k.Transport == "" || k.Transport == transport) && (k.LocalAddress == "" || k.LocalAddress == local) &&
						slices.ContainsFunc(k.Sources, func(s string) bool {
							_, netw, err := net.ParseCIDR(s)
							return s == src || (err == nil && src != "" && netw.Contains(net.ParseIP(src)))
						})
				})
				switch {
				case i < 0:
					out = append(out, aCall{src: src})
				case c.Classification[i].Action == ClassAllow:
					out = append(out, aCall{src, c.Classification[i].Name})
				}
			}
		}
	}
	return out
}

// names says whether the rule is written for the call from the trunk.
func (a aCall) names(r RoutingRule, from Trunk) bool {
	return (a.src != "" && slices.Contains(r.FromTrunks, from.Name)) || (a.class != "" && slices.Contains(r.FromRules, a.class))
}

// firstTrunk is the trunk a call to n from the trunk is offered first, worked out from docs/EMERGENCY.md and not from the rules WithEmergencyNet adds
// (TestTheModelIsWhatTheNetDoes holds the two against each other, and internal/render has the same for the script).
func firstTrunk(c Config, from Trunk, a aCall, n string) string {
	if c.LoST != nil && a.src != "" && slices.Contains(c.Emergency.Numbers, n) && !from.EmergencyByRules {
		return c.LoST.DefaultTrunk // the location query gave no answer
	}
	takes := func(r RoutingRule) bool {
		return !r.Parallel() && r.NamesEmergency(c.emergencyNumbers()) && r.Numbers().Match(n)
	}
	for _, r := range c.Routing {
		if takes(r) && (len(r.FromTrunks)+len(r.FromRules) == 0 || a.names(r, from)) {
			return r.To[0]
		}
	}
	routed, length := "", 0
	for _, r := range c.Routes {
		if strings.HasPrefix(n, r.Prefix) && len(r.Prefix) > length {
			routed, length = r.Trunk, len(r.Prefix)
		}
	}
	if routed != "" {
		return routed
	}
	// nobody wrote where this call goes: the trunks the rules for other calls name, then all of them, those with the media of the first
	var order []Trunk
	for _, r := range c.Routing {
		for _, name := range r.To {
			if takes(r) && r.NamesEmergency([]string{n}) { // a rule for 911 takes 9110 too, and is not written for it
				order = append(order, c.Trunks[slices.IndexFunc(c.Trunks, func(t Trunk) bool { return t.Name == name })])
			}
		}
	}
	order = append(order, c.Trunks...)
	first := order[0]
	if first.Name != from.Name || a.src == "" || c.selectableBySource(from) != nil {
		return first.Name
	}
	others := slices.DeleteFunc(order, func(t Trunk) bool { return t.Name == from.Name })
	for _, t := range others {
		if ok, _ := c.canFollow(first, t); ok {
			return t.Name
		}
	}
	return others[0].Name
}

// goesBack says, call by call, whether a call to n from the trunk is offered to that trunk first.
func goesBack(c Config, from Trunk, n string, anyLink bool) bool {
	return slices.ContainsFunc(callsFrom(c, from, anyLink), func(a aCall) bool { return firstTrunk(c, from, a, n) == from.Name })
}

func TestTheModelIsWhatTheNetDoes(t *testing.T) {
	moved := 0
	randomConfigs(t, func(c Config) {
		rules := c.WithEmergencyNet().Routing
		for _, from := range c.Trunks {
			for _, n := range c.emergencyNumbers() {
				for _, a := range callsFrom(c, from, false) {
					if c.LoST != nil && a.src != "" && slices.Contains(c.Emergency.Numbers, n) && !from.EmergencyByRules {
						continue
					}
					i := slices.IndexFunc(rules, func(r RoutingRule) bool {
						return !r.Parallel() && !r.Marked() && r.NamesEmergency(c.emergencyNumbers()) && r.Numbers().Match(n) && (len(r.FromTrunks)+len(r.FromRules) == 0 || a.names(r, from))
					})
					if i < 0 || rules[i].To[0] != firstTrunk(c, from, a, n) {
						t.Fatalf("a call to %s from %s: rule %d of %+v, the model says %s\n%s", n, from.Name, i, rules, firstTrunk(c, from, a, n), text(c))
					}
					if strings.Contains(rules[i].Name, "-from-") {
						moved++
					}
				}
			}
		}
	})
	if moved < 1000 {
		t.Errorf("only %d calls had their source moved: the test shows little", moved)
	}
}

// sentElsewhere says whether some rule written for the calls of the trunk sends them to another one.
func sentElsewhere(c Config, from Trunk) bool {
	calls := callsFrom(c, from, false)
	return slices.ContainsFunc(c.Routing, func(r RoutingRule) bool {
		return r.To[0] != from.Name && slices.ContainsFunc(calls, func(a aCall) bool { return a.names(r, from) })
	})
}

// toldBack says whether a warning or note tells that calls to n from the trunk go back to it.
func toldBack(c Config, ws []Warning, trunk, n string) (Warning, bool) {
	for _, w := range ws {
		if strings.Contains(w.Text, fmt.Sprintf("from trunk %q", trunk)) && strings.Contains(w.Text, "back") &&
			((strings.Contains(w.Text, "lost.default_trunk") && c.byLocation(n) && strings.HasPrefix(w.Text, "An emergency call")) || slices.Contains(regexp.MustCompile(`[0-9]+`).FindAllString(strings.SplitN(w.Text, "trunk", 2)[0], -1), n)) {
			return w, true
		}
	}
	return Warning{}, false
}

func randomConfigs(t *testing.T, do func(c Config)) {
	t.Helper()
	r := rand.New(rand.NewPCG(911, 2026)) //nolint:gosec // a fixed seed: the same configurations at every run
	valid := 0
	for range 60000 {
		if c := randomConfig(r); c.Validate() == nil {
			valid++
			do(c)
		}
		if t.Failed() {
			return
		}
	}
	if valid < 5000 {
		t.Errorf("only %d configurations were valid", valid)
	}
	t.Logf("%d valid configurations", valid)
}

func text(c Config) string { b, _ := json.MarshalIndent(c, "", " "); return string(b) }

func TestNoEmergencyCallGoesBackToItsSourceWithoutAWord(t *testing.T) {
	back := 0
	randomConfigs(t, func(c Config) {
		ws := c.Warnings()
		for _, from := range c.Trunks {
			for _, n := range c.emergencyNumbers() {
				is := goesBack(c, from, n, false)
				w, told := toldBack(c, ws, from.Name, n)
				if is {
					back++
				}
				// the one case left out: a site without the emergency section, and no rule that sends the trunk's calls elsewhere
				if is && !told && (c.Emergency != nil || sentElsewhere(c, from)) {
					t.Fatalf("a call to %s from %s goes back to it and nothing says so: %+v\n%s", n, from.Name, ws, text(c))
				}
				if told && !goesBack(c, from, n, true) {
					t.Fatalf("a call to %s from %s does not go back: %+v\n%s", n, from.Name, w, text(c))
				}
			}
		}
	})
	if back < 1000 {
		t.Errorf("only %d calls went back: the test shows little", back)
	}
}

var (
	ruleText   = regexp.MustCompile(`pattern ("[0-9]+"(?:, "[0-9]+")*), from_trunks \["([a-z]+)"\], to(?: \["([a-z]+)"\]|: the trunk that should answer them)`)
	beforeText = regexp.MustCompile(`Add a routing rule before rule "([a-z0-9-]+)"`)
	changeText = regexp.MustCompile(`Change rule "([a-z0-9-]+)": to(?: \["([a-z]+)"\]|: the trunk that should answer them)`)
)

// Doing what the text says, word for word, gives a configuration that is accepted and ends the warning.
func TestEverySuggestedRuleIsAcceptedAndCures(t *testing.T) {
	added, changed := 0, 0
	randomConfigs(t, func(c Config) {
		for _, w := range c.Warnings() {
			if (w.Code != WarnEmergencyBack && w.Code != WarnEmergencyNoRoute) || strings.Contains(w.Do, "from_trunks cannot name") || strings.Contains(w.Text, "lost.default_trunk") {
				continue
			}
			var trunk string
			numbers := regexp.MustCompile(`[0-9]+`).FindAllString(strings.SplitN(w.Text, "trunk", 2)[0], -1)
			to := func(named string) []string {
				if named != "" {
					return []string{named}
				}
				i := slices.IndexFunc(c.Trunks, func(o Trunk) bool { return o.Name != trunk })
				return []string{c.Trunks[i].Name}
			}
			cured := c
			cured.Routing = slices.Clone(c.Routing)
			if m := changeText.FindStringSubmatch(w.Do); m != nil {
				trunk = regexp.MustCompile(`from trunk "([a-z]+)"`).FindStringSubmatch(w.Text)[1]
				i := slices.IndexFunc(cured.Routing, func(r RoutingRule) bool { return r.Name == m[1] })
				cured.Routing[i].To = to(m[2])
				if strings.Contains(w.Do, "without failover_on") {
					cured.Routing[i].FailoverOn = nil
				}
				changed++
			} else if m := ruleText.FindStringSubmatch(w.Do); m != nil {
				trunk = m[2]
				at := len(cured.Routing)
				if b := beforeText.FindStringSubmatch(w.Do); b != nil {
					at = slices.IndexFunc(cured.Routing, func(r RoutingRule) bool { return r.Name == b[1] })
				}
				for i, n := range regexp.MustCompile(`[0-9]+`).FindAllString(m[1], -1) {
					cured.Routing = slices.Insert(cured.Routing, at, RoutingRule{Name: fmt.Sprintf("new%d", i), Pattern: n, FromTrunks: []string{trunk}, To: to(m[3])})
				}
				added++
			} else if strings.Contains(w.Text, "back") {
				t.Fatalf("no cure can be read from %+v", w)
			} else {
				continue
			}
			if err := cured.Validate(); err != nil {
				t.Fatalf("%v: %+v\n%s", err, w, text(c))
			}
			trunkIs := cured.Trunks[slices.IndexFunc(cured.Trunks, func(o Trunk) bool { return o.Name == trunk })]
			for _, n := range numbers {
				if _, still := toldBack(cured, cured.Warnings(), trunk, n); still || goesBack(cured, trunkIs, n, false) {
					t.Fatalf("a call to %s from %s still goes back after: %+v\nnow: %+v\n%s", n, trunk, w, cured.Warnings(), text(c))
				}
			}
		}
	})
	if added < 500 || changed < 20 {
		t.Errorf("%d rules added and %d changed: the test shows little", added, changed)
	}
}

// Where a warning says a call of a trunk goes, it does.
func TestAWarningNamesTheTrunkACallGoesTo(t *testing.T) {
	offered := regexp.MustCompile(`comes in from trunk "([a-z]+)" is offered to "([a-z]+)" first|came in from trunk "([a-z]+)" itself is offered to "([a-z]+)" first`)
	seen := map[string]int{}
	randomConfigs(t, func(c Config) {
		for _, w := range c.Warnings() {
			m := offered.FindStringSubmatch(w.Text)
			if m == nil {
				continue
			}
			seen[w.Code]++
			from := c.Trunks[slices.IndexFunc(c.Trunks, func(o Trunk) bool { return o.Name == m[1]+m[3] })]
			for _, n := range regexp.MustCompile(`[0-9]+`).FindAllString(strings.SplitN(w.Text, "trunk", 2)[0], -1) {
				if !slices.ContainsFunc(callsFrom(c, from, true), func(a aCall) bool { return firstTrunk(c, from, a, n) == m[2]+m[4] }) {
					t.Fatalf("%s: %+v\n%s", n, w, text(c))
				}
			}
		}
	})
	if seen[WarnEmergencyNoRoute] < 500 || seen[WarnEmergencyElsewhere] < 20 {
		t.Errorf("the test shows little: %v", seen)
	}
}
