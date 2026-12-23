// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"encoding/json"
	"fmt"
	"slices"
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

func TestWarnsThatAnEmergencyCallGoesBackWhereItCameFrom(t *testing.T) {
	c := psap()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := firstFor(c, "esinet", "911"); got != "esinet" {
		t.Fatalf("the case is gone: a call to 911 from the esinet is offered to %s first", got)
	}
	ws := c.Warnings()
	if len(ws) != 1 || ws[0].Code != WarnEmergencyNoRoute || ws[0].Level != LevelWarning {
		t.Fatalf("one cause, one warning: %+v", ws)
	}
	for _, want := range []string{`"esinet"`, `"all-in"`, "911", "back"} {
		if !strings.Contains(ws[0].Text, want) {
			t.Errorf("the text does not say %s: %s", want, ws[0].Text)
		}
	}
	for _, want := range []string{`prefix "911"`, `from_trunks ["esinet"]`, `to ["chs"]`} {
		if !strings.Contains(ws[0].Do, want) {
			t.Errorf("the rule to add does not say %s: %s", want, ws[0].Do)
		}
	}
	// doing what it says is a valid configuration, sends the call to the call handling system, and ends the warning
	c.Routing = append(c.Routing, RoutingRule{Name: "sos", Prefix: "911", FromTrunks: []string{"esinet"}, To: []string{"chs"}})
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := firstFor(c, "esinet", "911"); got != "chs" {
		t.Errorf("offered to %s first", got)
	}
	if ws := c.Warnings(); len(ws) != 0 {
		t.Errorf("%+v", ws)
	}
}

// A rule for 911 that is only for the calls of another trunk names the ESInet as the place to go: the calls from the ESInet go back to it.
func TestWarnsWhenARuleForAnotherTrunkSendsItBack(t *testing.T) {
	c := psap()
	c.Routing = append(c.Routing, RoutingRule{Name: "sos-out", Prefix: "911", FromTrunks: []string{"chs"}, To: []string{"esinet"}})
	if got := firstFor(c, "esinet", "911"); got != "esinet" {
		t.Fatalf("offered to %s first", got)
	}
	// with no emergency section the same shape is an ordinary business too (a carrier that never sends a call to 911, and everything from it to the PBX), and
	// only a person knows which: a note
	if ws := c.Warnings(); len(ws) != 1 || ws[0].Code != WarnEmergencyBack || ws[0].Level != LevelNote || !strings.Contains(ws[0].Do, `Nothing, if "esinet" never sends`) {
		t.Errorf("a site without the emergency class: %+v", ws)
	}
	c.Emergency = &Emergency{Numbers: []string{"911"}}
	w, ok := warned(c.Warnings(), WarnEmergencyBack)
	if !ok || w.Level != LevelWarning || !strings.Contains(w.Text, `"esinet"`) || !strings.Contains(w.Do, `from_trunks ["esinet"]`) || !strings.Contains(w.Do, `to ["chs"]`) {
		t.Fatalf("%+v", c.Warnings())
	}
	c.Routing = append(c.Routing, RoutingRule{Name: "sos-in", Prefix: "911", FromTrunks: []string{"esinet"}, To: []string{"chs"}})
	if ws := c.Warnings(); len(ws) != 0 {
		t.Errorf("%+v", ws)
	}
}

func TestWarnsWhenARuleWrittenForATrunkSendsItsEmergencyCallsBackToIt(t *testing.T) {
	c := psap()
	c.Routing = []RoutingRule{{Name: "sos", Prefix: "911", FromTrunks: []string{"esinet"}, To: []string{"esinet", "chs"}}}
	w, ok := warned(c.Warnings(), WarnEmergencyBack)
	if !ok || !strings.Contains(w.Text, `"sos"`) || !strings.Contains(w.Text, `"esinet"`) || strings.Contains(w.Text, netPrefix) {
		t.Errorf("%+v", c.Warnings())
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

	located := psap()
	located.Emergency = &Emergency{Numbers: []string{"911"}}
	located.LoST = &LoST{Servers: []string{"https://ecrf.example.com/lost"}, DefaultTrunk: "chs"}

	for name, c := range map[string]Config{"a node not set up": {}, "a business with a carrier and a PBX": business, "a business with one trunk": one,
		"a PSAP": center, "a PSAP that routes by location": located} {
		want := []string{}
		if name == "a business with a carrier and a PBX" {
			want = []string{WarnEmergencyBack} // a note: see TestWarnsWhenARuleForAnotherTrunkSendsItBack
		}
		if ws := c.Warnings(); !slices.Equal(codes(ws), want) || slices.ContainsFunc(ws, func(w Warning) bool { return w.Level != LevelNote }) {
			t.Errorf("%s: %+v", name, ws)
		}
	}
}

// By location only the calls the class takes are routed: a number that is not in emergency.numbers, or a source that may not mark a call, still needs a route.
func TestRoutingByLocationCoversOnlyWhatItTakes(t *testing.T) {
	c := psap()
	c.Emergency = &Emergency{Numbers: []string{"112"}}
	c.LoST = &LoST{Servers: []string{"https://ecrf.example.com/lost"}, DefaultTrunk: "chs"}
	w, ok := warned(c.Warnings(), WarnEmergencyNoRoute)
	if !ok || !strings.Contains(w.Text, "911") || strings.Contains(w.Text, "112") {
		t.Errorf("911 is not one of its numbers: %+v", c.Warnings())
	}
	c.Emergency.Numbers = []string{"911"}
	c.Security.AllowedSources = []string{"198.51.100.0/24"}
	w, ok = warned(c.Warnings(), WarnEmergencyNoRoute)
	if !ok || strings.Contains(w.Text, "back") {
		t.Errorf("an allowed source is not routed by location, and is no trunk to go back to: %+v", c.Warnings())
	}
}

func TestNumbersWithTheSameFaultAreOneWarning(t *testing.T) {
	c := psap()
	c.Emergency = &Emergency{Numbers: []string{"112", "933"}}
	if ws := c.Warnings(); len(ws) != 1 || !strings.Contains(ws[0].Text, "112, 911, 933") {
		t.Errorf("%+v", ws)
	}
}

// A trunk that no emergency call can move on to is a fact, and at many sites as it should be (the ESInet and the call handling system on links of their own).
func TestATrunkThatIsNoFallbackIsANote(t *testing.T) {
	c := psap()
	c.Routes = []Route{{Name: "sos", Prefix: "911", Trunk: "chs"}}
	c.Trunks[0].AllowedCodecs = []string{"PCMU"}
	ws := c.Warnings()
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
	ws := c.Warnings()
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
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if ws := c.Warnings(); len(ws) != 0 {
		t.Errorf("%+v", ws)
	}
}

// Warnings go to everyone who may see the state: they hold names and numbers of the configuration, never an address, a file or a URL.
func TestAWarningHoldsNamesOnly(t *testing.T) {
	c := psap()
	c.Trunks[1].AllowedCodecs = []string{"PCMU"}
	c.TLSContexts = []TLSContext{{Name: "ctx", CAFile: "/etc/osbc/tls/marker-ca.pem", PrivateKeyFile: "/etc/osbc/tls/marker.key"}}
	c.Monitoring = &Monitoring{GrafanaURL: "https://marker.example.com"}
	b, _ := json.Marshal(c.Warnings())
	if len(c.Warnings()) != 2 {
		t.Fatalf("%s", b)
	}
	for _, bad := range []string{"203.0.113", "marker", "/etc"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("%q is in %s", bad, b)
		}
	}
	for _, w := range c.Warnings() {
		if w.Text == "" || w.Do == "" {
			t.Errorf("a warning says what is wrong and what to do: %+v", w)
		}
	}
	if got := codes(Config{}.Warnings()); len(got) != 0 {
		t.Errorf("%v", got)
	}
}
