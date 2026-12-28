// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func codes(ws []Warning) []string {
	out := []string{}
	for _, w := range ws {
		out = append(out, w.Code)
	}
	return out
}

func warned(ws []Warning, code string) (Warning, bool) {
	i := slices.IndexFunc(ws, func(w Warning) bool { return w.Code == code })
	if i < 0 {
		return Warning{}, false
	}
	return ws[i], true
}

// firstFor is where the rules in force offer a call to n from a trunk first: what the renderer writes, read by hand.
func firstFor(c Config, from, n string) string {
	for _, r := range c.WithEmergencyNet().Routing {
		if r.Parallel() || !r.NamesEmergency(c.emergencyNumbers()) || !r.Numbers().Match(n) {
			continue
		}
		if len(r.FromTrunks)+len(r.FromRules) == 0 || slices.Contains(r.FromTrunks, from) {
			return r.To[0]
		}
	}
	return ""
}

// psap is the case of the review: the ESInet first, the call handling system behind it, and a rule that takes "everything" from the ESInet, which emergency
// calls are not part of.
func psap() Config {
	c := three()
	c.Trunks = []Trunk{
		{Name: "esinet", Host: "203.0.113.1", Port: 5060, Transport: "udp"},
		{Name: "chs", Host: "203.0.113.2", Port: 5060, Transport: "udp"},
	}
	c.Routing = []RoutingRule{{Name: "all-in", FromTrunks: []string{"esinet"}, To: []string{"chs"}}}
	return c
}

// everywhere is a route for every number, for the calls that are marked as emergencies.
func everywhere(trunk string) []Route {
	var out []Route
	for d := range 10 {
		out = append(out, Route{Name: fmt.Sprintf("d%d", d), Prefix: fmt.Sprint(d), Trunk: trunk})
	}
	return out
}

func TestWarnsThatAnEmergencyCallGoesBackWhereItCameFrom(t *testing.T) {
	c := psap()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := firstFor(c, "esinet", "911"); got != "chs" {
		t.Fatalf("a call to 911 from the esinet is offered to %s first", got)
	}
	if ws := routingWarnings(c); len(ws) != 1 || strings.Contains(ws[0].Text, "back") || !strings.Contains(ws[0].Text, `from trunk "esinet" itself is offered to "chs" first`) {
		t.Errorf("it does not go back any more: %+v", ws)
	}
	// a trunk that cannot be told by its address gets its calls back
	c.Trunks[1].Host, c.Trunks[1].Port = c.Trunks[0].Host, 5070
	c.Classification = []ClassificationRule{{Name: "in", Action: ClassAllow, Sources: []string{"203.0.113.1"}}}
	c.Routing[0].FromTrunks, c.Routing[0].FromRules = nil, []string{"in"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	ws := routingWarnings(c)
	if len(ws) != 1 || ws[0].Code != WarnEmergencyNoRoute || ws[0].Level != LevelWarning {
		t.Fatalf("one cause, one warning: %+v", ws)
	}
	for _, want := range []string{`"esinet"`, `"all-in"`, "911", "back"} {
		if !strings.Contains(ws[0].Text, want) {
			t.Errorf("the text does not say %s: %s", want, ws[0].Text)
		}
	}
	for _, want := range []string{`pattern "911"`, `from_trunks ["esinet"]`, `to ["chs"]`} {
		if !strings.Contains(ws[0].Do, want) {
			t.Errorf("the rule to add does not say %s: %s", want, ws[0].Do)
		}
	}
	// doing what it says (an address of its own, and the rule) is a valid configuration, sends the call to the call handling system, and ends the warning
	c.Trunks[1].Host = "203.0.113.2"
	c.Routing = append(c.Routing, RoutingRule{Name: "sos", Prefix: "911", FromTrunks: []string{"esinet"}, To: []string{"chs"}})
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := firstFor(c, "esinet", "911"); got != "chs" {
		t.Errorf("offered to %s first", got)
	}
	if ws := routingWarnings(c); len(ws) != 0 {
		t.Errorf("%+v", ws)
	}
}

// A rule for 911 that is only for the calls of another trunk names the ESInet as the place to go. That does not send the calls from the ESInet back to it;
// a route to it does.
func TestWarnsWhenARouteForAnotherTrunkSendsItBack(t *testing.T) {
	c := psap()
	c.Routing = append(c.Routing, RoutingRule{Name: "sos-out", Prefix: "911", FromTrunks: []string{"chs"}, To: []string{"esinet"}})
	if got := firstFor(c, "esinet", "911"); got != "chs" || len(routingWarnings(c)) != 0 {
		t.Fatalf("offered to %s first: %+v", got, routingWarnings(c))
	}
	c.Routes = []Route{{Name: "sos", Prefix: "911", Trunk: "esinet"}}
	if got := firstFor(c, "esinet", "911"); got != "esinet" {
		t.Fatalf("offered to %s first", got)
	}
	// with no emergency section the same shape is an ordinary business too (a carrier that never sends a call to 911, and everything from it to the PBX), and
	// only a person knows which: a note
	if ws := routingWarnings(c); len(ws) != 1 || ws[0].Code != WarnEmergencyBack || ws[0].Level != LevelNote || !strings.Contains(ws[0].Do, `Nothing, if "esinet" never sends`) {
		t.Errorf("a site without the emergency class: %+v", ws)
	}
	c.Emergency = &Emergency{Numbers: []string{"911"}}
	w, ok := warned(routingWarnings(c), WarnEmergencyBack)
	if !ok || w.Level != LevelWarning || !strings.Contains(w.Text, `"esinet"`) || !strings.Contains(w.Do, `from_trunks ["esinet"]`) || !strings.Contains(w.Do, `to ["chs"]`) {
		t.Fatalf("%+v", routingWarnings(c))
	}
	c.Routing = append(c.Routing, RoutingRule{Name: "sos-in", Prefix: "911", FromTrunks: []string{"esinet"}, To: []string{"chs"}})
	c.Routes = everywhere("chs")
	if ws := routingWarnings(c); len(ws) != 0 {
		t.Errorf("%+v", ws)
	}
}

func TestWarnsWhenARuleWrittenForATrunkSendsItsEmergencyCallsBackToIt(t *testing.T) {
	c := psap()
	c.Routing = []RoutingRule{{Name: "sos", Prefix: "911", FromTrunks: []string{"esinet"}, To: []string{"esinet", "chs"}}}
	w, ok := warned(routingWarnings(c), WarnEmergencyBack)
	if !ok || !strings.Contains(w.Text, `"sos"`) || !strings.Contains(w.Text, `"esinet"`) || strings.Contains(w.Text, netPrefix) {
		t.Errorf("%+v", routingWarnings(c))
	}
}

// Sites that are set up right see no warning, and most of them no note either: a warning that is always there is not read.
func TestARightConfigurationHasNoWarning(t *testing.T) {
	business := three()
	business.Trunks = business.Trunks[:2]
	business.Trunks[0].Name, business.Trunks[1].Name = "carrier", "pbx"
	business.Routes = []Route{{Name: "out", Prefix: "1", Trunk: "carrier"}, {Name: "sos", Prefix: "911", Trunk: "carrier"}}
	business.Routing = []RoutingRule{{Name: "in", FromTrunks: []string{"carrier"}, To: []string{"pbx"}}}

	one := three()
	one.Trunks = one.Trunks[:1]
	one.Security.AllowedSources = []string{"198.51.100.0/24"}

	center := psap()
	center.Emergency = &Emergency{Numbers: []string{"911"}}
	center.Routing = append(center.Routing, RoutingRule{Name: "sos", Prefix: "911", To: []string{"chs"}, FromTrunks: []string{"esinet"}})

	center.Routes = everywhere("chs")

	located := psap()
	located.Routes = everywhere("chs")
	located.Emergency = &Emergency{Numbers: []string{"911"}}
	located.LoST = &LoST{Servers: []string{"https://ecrf.example.com/lost"}, DefaultTrunk: "chs"}

	for name, c := range map[string]Config{"a node not set up": {}, "a business with a carrier and a PBX": business, "a business with one trunk": one,
		"a PSAP": center, "a PSAP that routes by location": located} {
		want := []string{}
		if name == "a business with a carrier and a PBX" {
			want = []string{WarnEmergencyBack} // a note: see TestWarnsWhenARuleForAnotherTrunkSendsItBack
		}
		if c.Emergency != nil {
			want = []string{WarnEmergencyBack} // a note: 911 dialled at the call handling system itself comes back to it
		}
		if ws := routingWarnings(c); !slices.Equal(codes(ws), want) || slices.ContainsFunc(ws, func(w Warning) bool { return w.Level != LevelNote }) {
			t.Errorf("%s: %+v", name, ws)
		}
	}
}

// By location only the calls the class takes are routed: a number that is not in emergency.numbers, or a source that may not mark a call, still needs a route.
func TestRoutingByLocationCoversOnlyWhatItTakes(t *testing.T) {
	c := psap()
	c.Emergency = &Emergency{Numbers: []string{"112"}}
	c.LoST = &LoST{Servers: []string{"https://ecrf.example.com/lost"}, DefaultTrunk: "chs"}
	w, ok := warned(routingWarnings(c), WarnEmergencyNoRoute)
	if !ok || !strings.Contains(w.Text, "911") || strings.Contains(w.Text, "112") {
		t.Errorf("911 is not one of its numbers: %+v", routingWarnings(c))
	}
	c.Emergency.Numbers = []string{"911"}
	c.Security.AllowedSources = []string{"198.51.100.0/24"}
	w, ok = warned(routingWarnings(c), WarnEmergencyNoRoute)
	if !ok || strings.Contains(w.Text, "back") {
		t.Errorf("an allowed source is not routed by location, and is no trunk to go back to: %+v", routingWarnings(c))
	}
}

func TestNumbersWithTheSameFaultAreOneWarning(t *testing.T) {
	c := psap()
	c.Emergency = &Emergency{Numbers: []string{"112", "933"}}
	if ws := routingWarnings(c); !slices.Equal(codes(ws), []string{WarnEmergencyNoRoute}) || !strings.Contains(ws[0].Text, "112, 911, 933") {
		t.Errorf("%+v", ws)
	}
}

// A trunk that no emergency call can move on to is a fact, and at many sites as it should be (the ESInet and the call handling system on links of their own).
func TestATrunkThatIsNoFallbackIsANote(t *testing.T) {
	c := psap()
	c.Routes = []Route{{Name: "sos", Prefix: "911", Trunk: "chs"}}
	c.Trunks[0].AllowedCodecs = []string{"PCMU"}
	ws := routingWarnings(c)
	if len(ws) != 1 || ws[0].Code != WarnEmergencyNoFallback || ws[0].Level != LevelNote || !strings.Contains(ws[0].Text, `"esinet"`) || !strings.Contains(ws[0].Text, "codecs") || !strings.Contains(ws[0].Do, "Nothing") {
		t.Errorf("%+v", ws)
	}
}

// A site with hundreds of trunks gets a line it can read, not all their names.
func TestALongListOfTrunksIsCutShort(t *testing.T) {
	c := three()
	c.Trunks = nil
	for i := range MaxEmergencyChain + 200 {
		c.Trunks = append(c.Trunks, Trunk{Name: fmt.Sprintf("t%d", i), Host: fmt.Sprintf("203.0.113.%d", i+1), Port: 5060, Transport: "udp"})
	}
	c.Routes = []Route{{Name: "sos", Prefix: "911", Trunk: "t0"}}
	ws := routingWarnings(c)
	if len(ws) != 1 || len(ws[0].Text) > 600 || !strings.Contains(ws[0].Text, "and 195 more") {
		t.Errorf("%+v", ws)
	}
}

// The rule of the classification that admits the calls of a trunk says which rules take them.
func TestARuleByClassificationTakesTheCallsOfATrunk(t *testing.T) {
	c := psap()
	c.Emergency = &Emergency{Numbers: []string{"911"}}
	c.Classification = []ClassificationRule{{Name: "from-esinet", Action: ClassAllow, Sources: []string{"203.0.113.0/31"}}}
	c.Routing = append(c.Routing, RoutingRule{Name: "sos-out", Prefix: "911", FromTrunks: []string{"chs"}, To: []string{"esinet"}},
		RoutingRule{Name: "sos-in", Prefix: "911", FromRules: []string{"from-esinet"}, To: []string{"chs"}})
	c.Routes = everywhere("chs")
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if ws := routingWarnings(c); len(ws) != 0 {
		t.Errorf("%+v", ws)
	}
}

// Warnings go to everyone who may see the state: they hold names and numbers of the configuration, never an address, a file or a URL.
func TestAWarningHoldsNamesOnly(t *testing.T) {
	c := psap()
	c.Trunks[1].AllowedCodecs = []string{"PCMU"}
	c.TLSContexts = []TLSContext{{Name: "ctx", CAFile: "/etc/osbc/tls/marker-ca.pem", PrivateKeyFile: "/etc/osbc/tls/marker.key"}}
	c.Monitoring = &Monitoring{GrafanaURL: "https://marker.example.com"}
	b, _ := json.Marshal(routingWarnings(c))
	if len(routingWarnings(c)) != 2 {
		t.Fatalf("%s", b)
	}
	for _, bad := range []string{"203.0.113", "marker", "/etc"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("%q is in %s", bad, b)
		}
	}
	for _, w := range routingWarnings(c) {
		if w.Text == "" || w.Do == "" {
			t.Errorf("a warning says what is wrong and what to do: %+v", w)
		}
	}
	if got := codes(Config{}.Warnings()); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

func about(ws []Warning, code, trunk string) (Warning, bool) {
	i := slices.IndexFunc(ws, func(w Warning) bool { return w.Code == code && strings.Contains(w.Text, strconv.Quote(trunk)) })
	if i < 0 {
		return Warning{}, false
	}
	return ws[i], true
}

// A call routed by location goes to the default trunk when the location query gives no answer, also when it came from there.
func TestADefaultTrunkOfTheLocationQueryThatIsTheSourceIsTold(t *testing.T) {
	c := psap()
	c.Routes = everywhere("chs")
	c.Emergency = &Emergency{} // no number: the call asks for the service
	c.LoST = &LoST{Servers: []string{"https://ecrf.example.com/lost"}, DefaultTrunk: "esinet"}
	w, ok := about(routingWarnings(c), WarnEmergencyBack, "esinet")
	if !ok || w.Level != LevelWarning || !strings.Contains(w.Text, "lost.default_trunk") || !strings.Contains(w.Text, "no answer") || !strings.Contains(w.Do, "lost.default_trunk") || strings.Contains(w.Do, "from_trunks") {
		t.Errorf("no rule takes such a call, so none cures it: %+v", routingWarnings(c))
	}
	c.LoST.DefaultTrunk = "chs"
	if w, ok := about(routingWarnings(c), WarnEmergencyBack, "chs"); !ok || w.Level != LevelNote {
		t.Errorf("nothing says where the calls of chs go: %+v", routingWarnings(c))
	}
}

func TestATrunkThatNoRuleMentionsIsANoteAtASiteThatTakesEmergencyCalls(t *testing.T) {
	c := three()
	c.Routes = []Route{{Name: "sos", Prefix: "911", Trunk: "b"}}
	if ws := routingWarnings(c); len(ws) != 0 {
		t.Errorf("without the emergency section: %+v", ws)
	}
	c.Emergency = &Emergency{Numbers: []string{"911"}}
	w, ok := about(routingWarnings(c), WarnEmergencyBack, "b")
	if !ok || w.Level != LevelNote || len(routingWarnings(c)) != 1 || !strings.Contains(w.Do, "the trunk that should answer them") {
		t.Errorf("%+v", routingWarnings(c))
	}
}

// A classification rule speaks for a trunk only when it admits every address of it, first, and under no condition.
func TestAClassificationRuleIsNotBelievedTooEasily(t *testing.T) {
	base := func() Config {
		c := psap()
		c.Emergency = &Emergency{Numbers: []string{"911"}}
		c.Trunks[0].Sources = []string{"203.0.113.1", "203.0.113.9"}
		c.Classification = []ClassificationRule{{Name: "in", Action: ClassAllow, Sources: []string{"203.0.113.1", "203.0.113.9"}}}
		c.Routes = everywhere("esinet")
		c.Routing = []RoutingRule{{Name: "sos-in", Prefix: "911", FromRules: []string{"in"}, To: []string{"chs"}}}
		return c
	}
	if w, ok := about(base().Warnings(), WarnEmergencyBack, "esinet"); ok {
		t.Fatalf("the rule takes them all: %+v", w)
	}
	for name, change := range map[string]func(*Config){
		"one of two addresses": func(c *Config) { c.Classification[0].Sources = []string{"203.0.113.1"} },
		"an earlier rule": func(c *Config) {
			c.Classification = append([]ClassificationRule{{Name: "early", Action: ClassAllow, Sources: []string{"203.0.113.9"}}}, c.Classification...)
		},
		"a transport": func(c *Config) { c.Classification[0].Transport = "tcp" },
		"a local address": func(c *Config) {
			c.Listen.Addresses = []string{"192.0.2.12"}
			c.Classification[0].LocalAddress = "192.0.2.12"
		},
	} {
		c := base()
		change(&c)
		if err := c.Validate(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if w, ok := about(routingWarnings(c), WarnEmergencyBack, "esinet"); !ok || w.Level != LevelWarning {
			t.Errorf("%s: %+v", name, routingWarnings(c))
		}
	}
	c := base()
	c.Classification = []ClassificationRule{{Name: "in", Action: ClassAllow, Sources: []string{"203.0.113.1", "203.0.113.9"}, TLSPeerName: "esinet.example.com"}}
	if _, ok := about(routingWarnings(c), WarnEmergencyBack, "esinet"); !ok {
		t.Errorf("a peer name: %+v", routingWarnings(c))
	}
	c = base()
	c.Classification[0].Action, c.Routing = ClassReject, nil
	if w, ok := about(routingWarnings(c), WarnEmergencyBack, "esinet"); ok {
		t.Errorf("no call comes from it at all: %+v", w)
	}
}

// Only a rule that would take the number shows where the emergency calls of a trunk belong.
func TestTheSuggestedRuleDoesNotNameTheFax(t *testing.T) {
	c := three()
	c.Trunks[1].Name, c.Trunks[2].Name = "fax", "chs"
	c.Routing = []RoutingRule{{Name: "fax-in", Prefix: "1555", FromTrunks: []string{"a"}, To: []string{"fax"}}}
	w, ok := warned(routingWarnings(c), WarnEmergencyNoRoute)
	if !ok || strings.Contains(w.Do, "fax") || !strings.Contains(w.Do, "the trunk that should answer them") {
		t.Errorf("%+v", routingWarnings(c))
	}
	c.Routing = append(c.Routing, RoutingRule{Name: "in", FromTrunks: []string{"a"}, To: []string{"chs"}})
	if w, _ := warned(routingWarnings(c), WarnEmergencyNoRoute); !strings.Contains(w.Do, `to ["chs"]`) {
		t.Errorf("%+v", w)
	}
}

func TestTheCureFitsATrunkARuleCannotName(t *testing.T) {
	c := three()
	c.Routes = nil
	c.Trunks[1].Host = c.Trunks[0].Host
	c.Trunks[1].Port = 5070
	if w, _ := warned(routingWarnings(c), WarnEmergencyNoRoute); !strings.Contains(w.Do, `"b" sends from the same address`) || strings.Contains(w.Do, "sources first") {
		t.Errorf("%+v", w)
	}
	c = three()
	c.Trunks[0].Host = "esinet.example.com"
	if w, _ := warned(routingWarnings(c), WarnEmergencyNoRoute); !strings.Contains(w.Do, "sources first") {
		t.Errorf("%+v", w)
	}
}

// A rule only for the trunk would never be reached behind a new one: the validator refuses that, so the old rule is the one to change.
func TestARuleOnlyForTheTrunkIsChangedNotPrecededByAnother(t *testing.T) {
	c := psap()
	c.Routing = []RoutingRule{{Name: "sos", Pattern: "911", FromTrunks: []string{"esinet"}, To: []string{"esinet"}}}
	w, _ := warned(routingWarnings(c), WarnEmergencyBack)
	if !strings.Contains(w.Do, `Change rule "sos"`) || strings.Contains(w.Do, "Add a routing rule") || !strings.Contains(w.Do, `to ["chs"]`) {
		t.Errorf("%+v", w)
	}
}

// A call marked as an emergency that asks for an ordinary number follows the ordinary rules: nothing is missing, so nothing is told.
func TestAMarkedCallForAnOrdinaryNumberNeedsNoRoute(t *testing.T) {
	c := psap()
	c.Emergency = &Emergency{Numbers: []string{"911"}}
	for _, w := range routingWarnings(c) {
		if strings.Contains(w.Text, "marked") || strings.Contains(w.Text, "404") {
			t.Errorf("%+v", w)
		}
	}
}

// The calls of the ESInet no longer go back to it, but with a third trunk before the call handling system they go there, where no rule sends them.
func TestWarnsWhenACallGoesToAnotherTrunkThanItsRuleSays(t *testing.T) {
	c := psap()
	c.Trunks = slices.Insert(c.Trunks, 1, Trunk{Name: "carrier", Host: "203.0.113.9", Port: 5060, Transport: "udp"})
	c.Emergency = &Emergency{Numbers: []string{"911"}}
	c.Routing = append(c.Routing, RoutingRule{Name: "sos-out", Prefix: "911", FromTrunks: []string{"chs"}, To: []string{"esinet"}})
	w, ok := warned(routingWarnings(c), WarnEmergencyElsewhere)
	if !ok || w.Level != LevelWarning || firstFor(c, "esinet", "911") != "carrier" {
		t.Fatalf("%+v", routingWarnings(c))
	}
	for _, want := range []string{`from trunk "esinet"`, `"carrier" first`, `"all-in"`} {
		if !strings.Contains(w.Text, want) {
			t.Errorf("the text lacks %s: %s", want, w.Text)
		}
	}
	if strings.Contains(w.Text, "back") || !strings.Contains(w.Do, `pattern "911", from_trunks ["esinet"], to ["chs"]`) {
		t.Errorf("%+v", w)
	}
	c.Routing = append(c.Routing, RoutingRule{Name: "sos-in", Prefix: "911", FromTrunks: []string{"esinet"}, To: []string{"chs"}})
	if _, ok := warned(routingWarnings(c), WarnEmergencyElsewhere); ok {
		t.Errorf("%+v", routingWarnings(c))
	}
}

// The calls of a trunk that follow the rules are looked at like those of a site without location routing; its other emergency calls still go by location.
func TestATrunkWithEmergencyByRulesIsReadAsTheRulesAre(t *testing.T) {
	c := psap()
	c.Emergency = &Emergency{Numbers: []string{"911"}}
	c.LoST = &LoST{Servers: []string{"https://ecrf.example.com/lost"}, DefaultTrunk: "chs"}
	c.Routes = []Route{{Name: "sos", Prefix: "911", Trunk: "chs"}}
	if w, ok := about(routingWarnings(c), WarnEmergencyBack, "chs"); !ok || !strings.Contains(w.Text, "lost.default_trunk") || !strings.Contains(w.Do, "emergency_by_rules") {
		t.Errorf("the setting is named where it helps: %+v", routingWarnings(c))
	}
	c.Trunks[1].EmergencyByRules = true
	var rule, location bool
	for _, w := range routingWarnings(c) {
		rule = rule || (w.Code == WarnEmergencyBack && strings.HasPrefix(w.Text, "A call to 911 that comes in from trunk \"chs\" is offered back"))
		location = location || (w.Code == WarnEmergencyBack && strings.HasPrefix(w.Text, "A call for a service URN") && !strings.Contains(w.Do, "emergency_by_rules"))
	}
	if !rule || !location {
		t.Errorf("rule %v, location %v: %+v", rule, location, routingWarnings(c))
	}
	c.Routing = append(c.Routing, RoutingRule{Name: "sos-out", Prefix: "911", FromTrunks: []string{"chs"}, To: []string{"esinet"}})
	for _, w := range routingWarnings(c) {
		if strings.HasPrefix(w.Text, "A call to 911") {
			t.Errorf("%+v", w)
		}
	}
}

// A media relay by name is the one lookup left in the signalling service: a name server that is silent delays every start of a process by it.
func TestWarnsOfAMediaRelayByName(t *testing.T) {
	for socket, want := range map[string]bool{"udp:relay.example.com:22222": true, "udp:Relay:22222": true, "udp:localhost:22222": false, "udp:127.0.0.1:22222": false, "udp:192.0.2.9:22222": false} {
		c := Config{RTPEngine: RTPEngine{Socket: socket}, Trunks: []Trunk{{Name: "one", Host: "192.0.2.1"}}}
		w, ok := warned(routingWarnings(c), WarnRelayByName)
		if ok != want || ok && (w.Level != LevelWarning || strings.Contains(strings.ToLower(w.String()), "relay.example")) {
			t.Errorf("%s: %v %+v", socket, ok, w)
		}
	}
}

// routingWarnings are the warnings without the two that every configuration of these tests has, about the media ports (mediaclosed_test.go has them).
func routingWarnings(c Config) []Warning {
	return slices.DeleteFunc(c.Warnings(), func(w Warning) bool { return w.Code == WarnMediaNotStated || w.Code == WarnMediaUnfiltered })
}
