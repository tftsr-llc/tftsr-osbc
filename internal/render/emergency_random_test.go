// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// Calls from everywhere to emergency and other numbers, marked or not, are followed through the rendered script of random configurations, and each must go where
// the documents say (docs/EMERGENCY.md, CONFIG.md, LOST.md). The expectation is worked out here from the configuration alone.

func randomRouting(r *rand.Rand) config.Config {
	c := base()
	c.Trunks, c.Routes = nil, nil
	names := []string{"a", "b", "c", "d"}[:1+r.IntN(4)]
	addr := func() string { return fmt.Sprintf("203.0.113.%d", 1+r.IntN(12)) }
	two := r.IntN(5) == 0
	if two {
		c.Listen.Addresses = []string{"192.0.2.12"}
	}
	for _, n := range names {
		t := config.Trunk{Name: n, Host: addr(), Port: 5060, Transport: "udp"}
		switch r.IntN(6) {
		case 0:
			t.Host = n + ".example.com"
			if two {
				t.Sources = []string{addr()} // several listeners need the addresses
			}
		case 1:
			t.Sources = []string{t.Host, addr()}
		}
		if r.IntN(5) == 0 {
			t.AllowedCodecs = []string{"PCMU"}
		}
		if two && r.IntN(2) == 0 {
			t.LocalAddress = "192.0.2.12"
		}
		c.Trunks = append(c.Trunks, t)
	}
	if r.IntN(3) > 0 {
		c.Emergency = &config.Emergency{Numbers: [][]string{nil, {"911"}, {"911", "9110"}, {"112"}}[r.IntN(4)]}
		if r.IntN(3) == 0 {
			c.LoST = &config.LoST{Servers: []string{"http://198.51.100.50/lost"}, InsecureHTTP: true, DefaultTrunk: names[r.IntN(len(names))]}
			c.Trunks[r.IntN(len(names))].EmergencyByRules = r.IntN(2) == 0
		}
	}
	if r.IntN(3) == 0 {
		c.Classification = []config.ClassificationRule{{Name: "k", Action: config.ClassAllow, Sources: []string{[]string{addr(), "203.0.113.0/30", "198.51.100.7"}[r.IntN(3)]}}}
	}
	for i := range r.IntN(3) {
		c.Routes = append(c.Routes, config.Route{Name: fmt.Sprintf("r%d", i), Prefix: []string{"1", "9", "911", "112", "44"}[r.IntN(5)], Trunk: names[r.IntN(len(names))]})
	}
	for i := range r.IntN(5) {
		rr := config.RoutingRule{Name: fmt.Sprintf("p%d", i), Prefix: []string{"", "", "1555", "9", "911", "911", "112"}[r.IntN(7)]}
		for _, k := range r.Perm(len(names))[:1+r.IntN(len(names))] {
			rr.To = append(rr.To, names[k])
		}
		if r.IntN(5) == 0 {
			rr.Prefix, rr.Pattern = "", []string{"911", "911*", "[2-9]11", "91x", "9*"}[r.IntN(5)]
		}
		if r.IntN(3) > 0 {
			rr.FromTrunks = []string{names[r.IntN(len(names))]}
		}
		if len(c.Classification) > 0 && r.IntN(3) == 0 {
			rr.FromRules = []string{"k"}
		}
		if len(rr.To) > 1 && r.IntN(3) == 0 {
			rr.Mode = config.RoutingParallel
		}
		c.Routing = append(c.Routing, rr)
	}
	if r.IntN(2) == 0 {
		for i := range 1 + r.IntN(3) {
			n := []config.NumberRule{{Pattern: "4*", AddPrefix: "1"}, {Pattern: "1555*", RemoveLeft: 1}, {Pattern: "xxx", AddPrefix: "1555"}, {Pattern: "4420", RemoveLeft: 1, RemoveRight: 1, AddPrefix: "9", AddSuffix: "7"},
				{Pattern: "15*", RemoveLeft: 4, AddPrefix: "44"}}[r.IntN(5)]
			n.Name, n.Stage = fmt.Sprintf("n%d", i), config.NumberInbound
			if r.IntN(3) == 0 {
				n.Stage = config.NumberOutbound
				if r.IntN(2) == 0 {
					n.ToTrunks = []string{names[r.IntN(len(names))]}
				}
			} else if r.IntN(3) == 0 {
				n.FromTrunks = []string{names[r.IntN(len(names))]}
			}
			c.NumberRules = append(c.NumberRules, n)
		}
	}
	return c
}

// call is one INVITE.
type call struct {
	from   *config.Trunk // whose address it comes from; nil for another source
	src    string
	local  string
	number string // the user part, with its parameters, or a whole tel URI; "" asks for urn:service:sos
	marked bool   // Resource-Priority: esnet.1
}

func (k call) uri() string {
	if k.number == "" {
		return "urn:service:sos"
	}
	if strings.HasPrefix(strings.ToLower(k.number), "tel:") {
		return k.number
	}
	return "sip:" + k.number + "@192.0.2.10"
}

// readAs is the number the documents see in a user part: an emergency number may have parameters after it, any other user part is taken as it is.
func readAs(user string, numbers []string) string {
	n, _, params := strings.Cut(user, ";")
	if params && slices.Contains(numbers, strings.TrimPrefix(n, "+")) {
		return n
	}
	return user
}

// origin is the classification rule that admits the call, and whether its trunk is known: by an address no other trunk has.
func origin(c config.Config, k call) (class string, known bool) {
	for _, r := range c.Classification {
		if _, n, err := net.ParseCIDR(r.Sources[0]); r.Sources[0] == k.src || (err == nil && n.Contains(net.ParseIP(k.src))) {
			class = r.Name
		}
	}
	return class, k.from != nil && !slices.ContainsFunc(c.Trunks, func(t config.Trunk) bool {
		return t.Name != k.from.Name && t.Local(c.Listen) == k.from.Local(c.Listen) && slices.ContainsFunc(t.StaticAddresses(), func(a string) bool { return slices.Contains(k.from.StaticAddresses(), a) })
	})
}

// edited is the number as the first rule of the stage that takes it leaves it. to is the trunk an outbound rule is for.
func edited(c config.Config, k call, stage, to string) string {
	plus, n := "", k.number
	if strings.HasPrefix(n, "+") {
		plus, n = "+", n[1:]
	}
	_, known := origin(c, k)
	for _, r := range c.NumberRules {
		e := regexp.MustCompile("^" + strings.NewReplacer("x", "[0-9]", "*", "[0-9]*").Replace(r.Pattern) + "$")
		if r.Stage != stage || !e.MatchString(n) || (len(r.FromTrunks) > 0 && (!known || r.FromTrunks[0] != k.from.Name)) || (len(r.ToTrunks) > 0 && r.ToTrunks[0] != to) {
			continue
		}
		return plus + r.AddPrefix + n[r.RemoveLeft:len(n)-r.RemoveRight] + r.AddSuffix
	}
	return k.number
}

// expected is where the documents send the call, in the words of scriptRun.destinations, and the number its first destination gets.
func expected(c config.Config, k call) string {
	numbers := []string{"911"}
	if c.Emergency != nil {
		numbers = append(numbers, c.Emergency.Numbers...)
	}
	if tel := strings.ToLower(k.number); strings.HasPrefix(tel, "tel:") {
		// it names no host, so it is no request to this SBC, unless it dials an emergency number
		if k.number, _, _ = strings.Cut(tel[len("tel:"):], ";"); !slices.Contains(numbers, k.number) || strings.Contains(tel, "@") {
			return "403"
		}
	}
	asked := k.number
	where := routedAs(c, k)
	if where == "by location" {
		return where
	}
	if k.number == "" {
		return "403" // a service URN from a source that may not mark, or with no location routing
	}
	if slices.Contains(numbers, strings.TrimPrefix(readAs(k.number, numbers), "+")) {
		return where + " as " + asked // never edited
	}
	marked := c.Emergency != nil && k.from != nil && k.marked
	if marked && where != "404" {
		return where + " as " + asked
	}
	// an ordinary call, or the last try of a marked one
	k.number = edited(c, k, config.NumberInbound, "")
	if where = routedAs(c, k); where == "404" {
		return where
	}
	if !strings.HasPrefix(where, "[") { // several trunks at once: each has a number of its own
		return where
	}
	first, _, _ := strings.Cut(strings.Trim(where, "[]"), " ")
	return where + " as " + edited(c, k, config.NumberOutbound, first)
}

// routedAs is where a call for exactly this number goes, whatever the number rules say.
func routedAs(c config.Config, k call) string {
	var configured []string
	if c.Emergency != nil {
		configured = c.Emergency.Numbers
	}
	numbers := append([]string{"911"}, configured...)
	k.number = readAs(k.number, numbers)
	may := c.Emergency != nil && k.from != nil // an address written for a trunk
	if c.LoST != nil && may && (k.number == "" || (slices.Contains(configured, k.number) && !k.from.EmergencyByRules)) {
		return "by location"
	}
	if k.number == "" {
		return "404"
	}
	marked := may && (k.marked || slices.Contains(configured, k.number))
	strong := c.Emergency != nil && (k.marked || slices.Contains(configured, k.number))
	k.number = strings.TrimPrefix(k.number, "+") // no marker with it, but the same number to the rules and routes
	emergency := slices.Contains(numbers, k.number)
	if strings.Trim(k.number, "0123456789") != "" {
		return "404"
	}

	class, known := origin(c, k)
	written := func(r config.RoutingRule, n string) bool { // digit for digit
		return strings.HasPrefix(r.Prefix, n) || strings.HasPrefix(r.Pattern, n)
	}
	matches := func(r config.RoutingRule) bool {
		e := "^" + r.Prefix
		if r.Pattern != "" {
			e = "^" + strings.NewReplacer("x", "[0-9]", "*", "[0-9]*").Replace(r.Pattern) + "$"
		}
		return regexp.MustCompile(e).MatchString(k.number)
	}
	from := func(r config.RoutingRule) bool {
		return len(r.FromTrunks)+len(r.FromRules) == 0 || (known && slices.Contains(r.FromTrunks, k.from.Name)) || (class != "" && slices.Contains(r.FromRules, class))
	}
	takesEmergency := func(r config.RoutingRule) bool {
		return r.Mode == "" && slices.ContainsFunc(numbers, func(n string) bool { return written(r, n) })
	}
	first := func(only func(config.RoutingRule) bool) *config.RoutingRule {
		for i, r := range c.Routing {
			if only(r) && matches(r) && from(r) {
				return &c.Routing[i]
			}
		}
		return nil
	}
	var routed []string // longest prefix first
	for l := len(k.number); l > 0; l-- {
		for _, r := range c.Routes {
			if r.Prefix == k.number[:l] && !slices.Contains(routed, r.Trunk) {
				routed = append(routed, r.Trunk)
			}
		}
	}
	if !emergency {
		if marked {
			if r := first(takesEmergency); r != nil {
				return fmt.Sprint(r.To)
			}
			if len(routed) > 0 {
				return fmt.Sprint(routed[:1])
			}
			if r := first(func(r config.RoutingRule) bool { return !takesEmergency(r) }); r != nil {
				return fmt.Sprint(r.To) // in order, also those of a parallel rule
			}
			return "404"
		}
		if r := first(func(r config.RoutingRule) bool { return r.Mode == "" || !strong }); r != nil {
			if r.Mode != "" {
				return fmt.Sprint("all at once: ", r.To)
			}
			return fmt.Sprint(r.To)
		}
		if len(routed) > 0 {
			return fmt.Sprint(routed[:1])
		}
		return "404"
	}

	trunk := func(name string) config.Trunk {
		return c.Trunks[slices.IndexFunc(c.Trunks, func(t config.Trunk) bool { return t.Name == name })]
	}
	alike := func(a, b string) bool {
		x, y := trunk(a), trunk(b)
		return slices.Equal(x.AllowedCodecs, y.AllowedCodecs)
	}
	order := slices.Clone(routed)
	for _, r := range c.Routing {
		if r.Mode == "" && written(r, k.number) && matches(r) {
			order = append(order, r.To...)
		}
	}
	for _, t := range c.Trunks {
		order = append(order, t.Name)
	}
	list := func(out []string, without string) []string {
		for _, n := range order {
			if n != without && !slices.Contains(out, n) && (len(out) == 0 || alike(out[0], n)) {
				out = append(out, n)
			}
		}
		return out
	}
	if r := first(takesEmergency); r != nil {
		return fmt.Sprint(list(slices.Clone(r.To), ""))
	}
	all := list(nil, "")
	if !known || slices.Contains(routed, k.from.Name) || !slices.Contains(all, k.from.Name) {
		return fmt.Sprint(all)
	}
	if len(all) == 1 {
		if others := list(nil, k.from.Name); len(others) > 0 {
			return fmt.Sprint(others) // the source cannot share their media
		}
		return fmt.Sprint(all)
	}
	return fmt.Sprint(append(slices.DeleteFunc(all, func(n string) bool { return n == k.from.Name }), k.from.Name))
}

// hostCheck is the check of the script that a new call asks for this SBC.
func hostCheck(t *testing.T, f Files) []string {
	t.Helper()
	k := f["kamailio.cfg"]
	i := strings.Index(k, "\tif (!(uri == myself)")
	if i < 0 {
		t.Fatal("no check of the host")
	}
	// without the call record of the refusal and the end of its place at the LoST workers
	block := strings.NewReplacer("route(CDR_SL);", "", "route(LOST_DONE);", "").Replace(k[i : i+strings.Index(k[i:], "\n\t}\n")+3])
	return strings.Split(block, "\n")
}

// offered is where the rendered script sends the call.
func offered(t *testing.T, c config.Config, f Files, tables map[string]string, bodies map[string][]string, k call) string {
	t.Helper()
	r := &scriptRun{t: t, script: f["kamailio.cfg"] + f["routes.cfg"], src: k.src, local: k.local, uri: k.uri(), tables: tables, bodies: bodies,
		flags: map[string]bool{}, vars: map[string]string{"lostcall": "0"}}
	if c.LoST != nil {
		r.route("LOST_CLASS")
		if r.vars["lostcall"] == "1" {
			return "by location"
		}
	}
	if r.run(hostCheck(t, f)) == runExit {
		return r.reply
	}
	if k.number != "" {
		k.number, _ = r.read("$rU")
	}
	if c.Emergency != nil && (k.marked || k.number == "" || slices.Contains(c.Emergency.Numbers, readAs(k.number, c.Emergency.Numbers))) {
		r.flags["4"] = true
		r.route("EMERG_SRC")
		r.flags["2"] = r.vars["esrc"] == "1"
	}
	if r.route("DISPATCH") == runExit {
		return r.reply
	}
	if r.vars["rt"] == "" {
		return "404"
	}
	where := r.destinations()
	if r.vars["fork"] == "1" {
		return where
	}
	if strings.Contains(f["routes.cfg"], "$var(otrunk) = \""+r.vars["rt"]+"\";") {
		r.vars["otrunk"] = r.vars["rt"]
		r.route("NUM_OUT")
	}
	user, _ := r.read("$rU")
	return where + " as " + user
}

var tableEntry = regexp.MustCompile(`\$sht\((emergsrc=>[^)]+)\) = 1;`)

func TestEveryCallGoesWhereTheDocumentsSay(t *testing.T) {
	r := rand.New(rand.NewPCG(911, 2026)) //nolint:gosec // a fixed seed: the same configurations at every run
	seen := map[string]int{}
	for range 4000 {
		c := randomRouting(r)
		if c.Validate() != nil {
			continue
		}
		f, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureLoST))
		if err != nil {
			t.Fatal(err)
		}
		seen["configurations"]++
		tables, bodies := map[string]string{}, map[string][]string{}
		for _, m := range tableEntry.FindAllStringSubmatch(f["routes.cfg"], -1) {
			tables[m[1]] = "1"
		}
		for _, rt := range c.Routes {
			tables["routes=>"+rt.Prefix] = rt.Trunk
		}
		// the same configuration without inbound number rules: where a marked call went before they had a say
		plain, plainBodies := c, map[string][]string{}
		plain.NumberRules = slices.DeleteFunc(slices.Clone(c.NumberRules), func(n config.NumberRule) bool { return n.Stage == config.NumberInbound })
		var pf Files
		if len(plain.NumberRules) < len(c.NumberRules) {
			if pf, err = KamailioFor(plain, licenseWith(license.FeatureNENA, license.FeatureLoST)); err != nil {
				t.Fatal(err)
			}
		}
		calls := []call{{src: "198.51.100.7", local: "192.0.2.10"}}
		for i, tr := range c.Trunks {
			for _, a := range tr.StaticAddresses() {
				calls = append(calls, call{from: &c.Trunks[i], src: a, local: tr.Local(c.Listen)})
			}
		}
		for _, k := range calls {
			for _, k.number = range []string{"911", "112", "9110", "9111", "933", "444", "15551234", "4420", "", "911;phone-context=+1", "+911", "+911;x=y", "911;", "112;X=Y",
				"911%3Bx=y", "9111;x=y", "15551234;x=y", "tel:911", "TEL:911;phone-context=+1", "tel:+911", "tel:112", "tel:15551234", "tel:911;x@15551234", "tel:15551234;x@911"} {
				for _, k.marked = range []bool{false, true} {
					want, got := expected(c, k), offered(t, c, f, tables, bodies, k)
					if want != got {
						text, _ := json.MarshalIndent(c, "", " ")
						t.Fatalf("a call from %s to %q (marked %v): the script says %s, the documents %s\n%s\n%s", k.src, k.number, k.marked, got, want, text, routeOf(f["routes.cfg"], "DISPATCH"))
					}
					if pf != nil && k.marked && c.Emergency != nil && k.from != nil {
						before := offered(t, plain, pf, tables, plainBodies, k)
						if before != "404" && before != got {
							t.Fatalf("a marked call to %q went to %s and goes to %s", k.number, before, got)
						}
						if before == "404" && got != "404" {
							seen["last try"]++
						}
						ordinary := k
						if ordinary.marked = false; got == "404" && offered(t, c, f, tables, bodies, ordinary) != "404" {
							t.Fatalf("a marked call to %q from %s gets 404 and one that is not marked goes through", k.number, k.src)
						}
					}
					seen[strings.Split(want, " ")[0]]++
					seen["calls"]++
				}
			}
		}
	}
	t.Logf("%d calls in %d configurations, %d by the last try", seen["calls"], seen["configurations"], seen["last try"])
	if seen["configurations"] < 1000 || seen["404"] < 500 || seen["by"] < 500 || seen["all"] < 100 || seen["last try"] < 100 {
		t.Errorf("the test shows little: %v", seen)
	}
}
