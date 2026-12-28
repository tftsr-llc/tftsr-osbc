// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/numpattern"
)

// Levels of a Warning. A warning asks for a change; a note is a fact that is as it should be at many sites, told once where a change is reviewed.
const (
	LevelWarning = "warning"
	LevelNote    = "note"
)

// Codes of the warnings, for a program that reads them; a code keeps its meaning.
const (
	// WarnEmergencyNoRoute: no route and no rule is written for an emergency number, so the trunks are tried in the order they are written.
	WarnEmergencyNoRoute = "emergency_no_route"
	// WarnEmergencyBack: an emergency call that comes in from a trunk is offered to that same trunk first.
	WarnEmergencyBack = "emergency_back_to_source"
	// WarnEmergencyElsewhere: a rule shows where the calls of a trunk should go, and its emergency calls go to another trunk first.
	WarnEmergencyElsewhere = "emergency_not_by_rule"
	// WarnEmergencyNoFallback: an emergency call that fails on its first trunk does not move on to some other trunk.
	WarnEmergencyNoFallback = "emergency_no_fallback"
	// WarnMediaPortsOpen: media_networks are written for some, and the media ports stay open to everybody because others have none.
	WarnMediaPortsOpen = "media_ports_open"
	// WarnMediaLearnedOpen: media_source learned with ports that are open to everybody.
	WarnMediaLearnedOpen = "media_learned_open"
	// WarnMediaEmergency: media_source signalled or follow on the side of a call that can be an emergency call.
	WarnMediaEmergency = "media_source_emergency"
	// WarnMediaUnused: media_networks are written, and the ports of a media address nobody uses stay open.
	WarnMediaUnused = "media_address_unused"
	// WarnMediaCallerAny: a trunk with a media_source whose incoming calls cannot be told by their address, and get any.
	WarnMediaCallerAny = "media_source_caller_any"
	// WarnMediaFollow: media_source follow, which fits a party behind NAT only.
	WarnMediaFollow = "media_source_follow"
	// WarnRelayByName: the media relay has a host name, which the signalling service itself looks up.
	WarnRelayByName = "media_relay_by_name"
	// WarnReferUnknownSource: a trunk that does not pass transfers has no known address, so it cannot be told from a transferring trunk at the same one.
	WarnReferUnknownSource = "refer_unknown_source"
	// WarnHACrash: the dead time of a pair is so short that the other node powers a node off whose HA service has only crashed and is on its way back.
	WarnHACrash = "ha_dead_time_short"
	// WarnMediaNotStated: a trunk, or security, does not say where its audio comes from.
	WarnMediaNotStated = "media_not_stated"
	// WarnMediaUnfiltered: nothing of this SBC limits who may send to the media ports.
	WarnMediaUnfiltered = "media_unfiltered"
	// WarnProxyNameRules: a rule or emergency_by_rules names a trunk that has a host name element, whose calls they do not match.
	WarnProxyNameRules = "proxy_name_rules"
	// WarnProxyMediaClosed: calls are sent to an element of a proxy set whose audio the media firewall does not let in.
	WarnProxyMediaClosed = "proxy_media_closed"
)

// Warning is something that is legal in the configuration but worth a person's eye. Everyone who may see the state of the SBC sees it, so it is made of the names
// of trunks and rules and of emergency numbers only: never an address, a path, a URL or the text of a file.
type Warning struct {
	Code  string `json:"code"`
	Level string `json:"level"`
	// Text says what happens, Do what to change.
	Text string `json:"text"`
	Do   string `json:"do"`
}

func (w Warning) String() string { return w.Text + " " + w.Do }

// emergencyFault is one fault of the way an emergency number is carried; numbers with the same fault are told as one warning.
type emergencyFault struct {
	code, trunk string
	to          string // the trunk the calls of trunk should be sent to; empty when the configuration does not show which
	goes        string // the trunk the calls of trunk are offered first, when they do not go back to it
	by          string // the rule that sends the call back; empty when no rule takes it
	change      bool   // by is to be changed: a rule before it would leave a rule that is never reached, which is refused
	failover    bool   // by has failover_on, which one destination may not have
	misses      string // the rule that looks as if it took the call and does not
	parallel    bool   // it does not because it rings its trunks at once
	noReturn    bool   // the calls of trunk itself do not come back: they are routed by location, or refused
	unsure      bool   // nothing shows that the site takes emergency calls from trunk: a note
	noSource    bool   // trunk has no address in the configuration, so a rule cannot name it as a source yet
	twin        string // a trunk that sends from the same address, so a rule cannot name either as a source
}

// emergencyView is what the warnings read from a configuration, worked out once: a call to each of up to 17 numbers from each of up to 1000 trunks is followed.
type emergencyView struct {
	Config
	multi    bool
	patterns []numpattern.Pattern // of the routing rules
	sos      []bool               // the routing rules that take emergency calls
	origins  [][]string           // for each trunk, see origins
	naming   [][]int              // for each trunk, the routing rules that name it, or a classification rule that may admit a call of it, in order
	senders  map[string][]int     // the trunks that send from an address (on one listener)
}

func (c Config) emergencyView() emergencyView {
	v := emergencyView{Config: c, multi: len(c.Listen.All()) > 1, senders: map[string][]int{}}
	numbers := c.emergencyNumbers()
	byTrunk, byClass := map[string][]int{}, map[string][]int{}
	for i, r := range c.Routing {
		p := r.Numbers()
		v.patterns = append(v.patterns, p)
		v.sos = append(v.sos, len(r.To) > 0 && !r.Parallel() && slices.ContainsFunc(numbers, p.Names))
		if len(r.To) == 0 {
			continue
		}
		for _, n := range r.FromTrunks {
			byTrunk[n] = append(byTrunk[n], i)
		}
		for _, n := range r.FromRules {
			byClass[n] = append(byClass[n], i)
		}
	}
	classes := c.sourceClasses()
	for i, t := range c.Trunks {
		addresses := c.SIPAddresses(t)
		o := origins(classes, addresses)
		naming := slices.Clone(byTrunk[t.Name])
		for _, class := range o {
			naming = append(naming, byClass[class]...)
		}
		slices.Sort(naming)
		v.origins, v.naming = append(v.origins, o), append(v.naming, slices.Compact(naming))
		for _, a := range addresses {
			v.senders[v.sender(t, a)] = append(v.senders[v.sender(t, a)], i)
		}
	}
	return v
}

// sender is the key of an address in senders: with several listeners a source is known on its trunk's own only.
func (v emergencyView) sender(t Trunk, addr string) string {
	if v.multi {
		return t.Local(v.Listen) + " " + addr
	}
	return addr
}

// sourceClass is a classification rule as the source of a call is held against it.
type sourceClass struct {
	name        string
	reject      bool
	conditional bool // it asks for more than the address (the only listen address is no question), so it may pass over a call from one it holds
	networks    []*net.IPNet
}

func (c Config) sourceClasses() []sourceClass {
	var out []sourceClass
	for _, r := range c.Classification {
		k := r.compiled()
		s := sourceClass{name: r.Name, reject: k.Reject, conditional: k.Transport != "" || (k.Local != "" && len(c.Listen.All()) > 1) || k.TLSPeerName != ""}
		for _, n := range k.Networks {
			if _, network, err := net.ParseCIDR(n); err == nil {
				s.networks = append(s.networks, network)
			}
		}
		out = append(out, s)
	}
	return out
}

func (s sourceClass) holds(ip net.IP) bool {
	return len(s.networks) == 0 || slices.ContainsFunc(s.networks, func(n *net.IPNet) bool { return n.Contains(ip) })
}

// origins are the classification rules a call from one of the addresses may be admitted by, "" for none, each once. The first rule that holds the address
// decides; one with a condition besides the address may do so or pass the call on, so both are followed. None at all: every call of the trunk is refused.
// The addresses a host name resolves to are not known here: a trunk that has no other is admitted by no rule.
func origins(classes []sourceClass, addresses []string) []string {
	if len(addresses) == 0 {
		return []string{""}
	}
	var out []string
	add := func(class string) {
		if !slices.Contains(out, class) {
			out = append(out, class)
		}
	}
	for _, a := range addresses {
		ip, decided := net.ParseIP(a), false
		for _, k := range classes {
			if !k.holds(ip) {
				continue
			}
			if !k.reject {
				add(k.name)
			}
			if !k.conditional {
				decided = true
				break
			}
		}
		if !decided {
			add("")
		}
	}
	return out
}

func anySource(r RoutingRule) bool { return len(r.FromTrunks)+len(r.FromRules) == 0 }

// Warnings are what is legal in the configuration but worth a person's eye; they never stop it from being used.
func (c Config) Warnings() []Warning {
	out := append(c.relayWarnings(), c.emergencyWarnings()...)
	out = append(out, c.referWarnings()...)
	out = append(out, c.proxyNameWarnings()...)
	if c.HA != nil {
		out = append(out, c.HA.warnings()...)
	}
	return append(out, c.mediaWarnings()...)
}

func (c Config) relayWarnings() []Warning {
	host, _, _ := strings.Cut(strings.TrimPrefix(c.RTPEngine.Socket, "udp:"), ":")
	if host == "" || strings.EqualFold(host, "localhost") || net.ParseIP(host) != nil {
		return nil
	}
	return []Warning{{Code: WarnRelayByName, Level: LevelWarning,
		Text: "The media relay is given by a host name: the signalling service looks it up when it starts, and may ask a name server for other names too. Each name server that does not answer holds a process that handles calls for a second.",
		Do:   "Enter the address of the media relay in rtpengine.socket."}}
}

func (c Config) referWarnings() []Warning {
	if !slices.ContainsFunc(c.Trunks, func(t Trunk) bool { return t.ReferPolicy() == ReferPass }) {
		return nil
	}
	var names []string
	for _, t := range c.Trunks {
		if t.ReferPolicy() == ReferRefuse && len(c.SIPAddresses(t)) == 0 {
			names = append(names, t.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	return []Warning{{Code: WarnReferUnknownSource, Level: LevelWarning,
		Text: "Trunks that do not pass transfers are named by a host name and list no sources: " + strings.Join(names, ", ") + ". If one sends from the address of a trunk that passes transfers, its calls may transfer too.",
		Do:   "List the sources of these trunks."}}
}

// proxyNameWarnings: a host name of a proxy set element never says which trunk a call is from (names move, and another trunk may answer from the same address),
// so where the rules name a trunk that has one, its calls from those addresses pass them by.
func (c Config) proxyNameWarnings() []Warning {
	named := map[string]bool{}
	for _, r := range c.Routing {
		for _, t := range r.FromTrunks {
			named[t] = true
		}
	}
	for _, r := range c.NumberRules {
		for _, t := range r.FromTrunks {
			named[t] = true
		}
	}
	var names []string
	for _, t := range c.Trunks {
		if (named[t.Name] || t.EmergencyByRules) && slices.ContainsFunc(c.SIPMembers(t), func(m TrustedAddress) bool { return m.Host != "" }) {
			names = append(names, "trunk "+t.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	return []Warning{{Code: WarnProxyNameRules, Level: LevelWarning,
		Text: "Calls from the host name elements of " + strings.Join(shorten(names), ", ") + " are not taken for the trunk's by from_trunks, number rules or emergency_by_rules: those rules pass them by, and an emergency call among them is routed by location (LoST) where that is set up.",
		Do:   "Write the addresses or networks the calls come from in place of the host names."}}
}

// emergencyWarnings are the ones about emergency calls. A configuration with fewer than two trunks has none: there is no choice to make for an emergency call.
func (c Config) emergencyWarnings() []Warning {
	if len(c.Trunks) < 2 {
		return nil
	}
	v := c.emergencyView()
	allLocated := v.allLocated()
	var faults []emergencyFault
	numbers := map[emergencyFault][]string{}
	chains := map[string][]string{}
	for _, n := range c.emergencyNumbers() {
		byLocation := v.byLocation(n)
		if !byLocation || !allLocated {
			chains[n] = c.chain(nil, n)
		}
		for _, f := range v.faults(n, chains[n], byLocation) {
			if _, ok := numbers[f]; !ok {
				faults = append(faults, f)
			}
			numbers[f] = append(numbers[f], n)
		}
	}
	var out []Warning
	for _, f := range faults {
		out = append(out, f.warning(numbers[f]))
	}
	out = append(out, v.defaultTrunkWarning()...)
	return append(out, c.fallbackNotes(chains)...)
}

// faults are the faults of the way a call to n is carried. chain is where a call goes that no rule takes; it is empty when every call to n is routed by location.
func (v emergencyView) faults(n string, chain []string, byLocation bool) []emergencyFault {
	if len(chain) == 0 {
		return nil
	}
	first := chain[0]
	i := slices.IndexFunc(v.Trunks, func(t Trunk) bool { return t.Name == first })
	// a call that no rule takes goes back to the first trunk only where a route names it or its calls cannot be told apart
	goes := ""
	if to := v.sourceLast(chain, v.routedTo(n), first, n); len(to) > 0 && v.selectableBySource(v.Trunks[i]) == nil {
		goes = to[0]
	}
	takes, open := make([]bool, len(v.Routing)), -1 // open is the first rule that takes a call to n from anywhere
	explicit := slices.ContainsFunc(v.Routes, func(r Route) bool { return strings.HasPrefix(n, r.Prefix) })
	for i, r := range v.Routing {
		takes[i] = v.sos[i] && v.patterns[i].Match(n)
		explicit = explicit || takes[i]
		if takes[i] && open < 0 && anySource(r) {
			open = i
		}
	}
	if !explicit {
		f := v.faultOf(WarnEmergencyNoRoute, i, n, takes)
		f.noReturn, f.goes = (byLocation && v.located(i)) || len(v.origins[i]) == 0, goes
		return []emergencyFault{f}
	}
	var out []emergencyFault
	for k, t := range v.Trunks {
		if byLocation && v.located(k) {
			continue
		}
		by, back := v.sendsBack(k, takes, open, first)
		if !back {
			continue
		}
		// A rule that is written for the calls of the trunk and sends them back is a fault wherever it is. Where none is, only the emergency section marks a
		// site that takes such calls, and only a rule that sends the trunk's other calls elsewhere shows that it is a place they come from. A business
		// whose route for 911 is its carrier has the same shape, and its carrier never sends it such a call.
		written := by >= 0 && by != open
		elsewhere := slices.ContainsFunc(v.naming[k], func(i int) bool { return v.Routing[i].To[0] != t.Name })
		if !written && !elsewhere && v.Emergency == nil {
			continue
		}
		f := v.faultOf(WarnEmergencyBack, k, n, takes)
		if by < 0 && goes != "" {
			if f.misses == "" || f.to == goes {
				continue // it goes to another trunk, and nothing shows that it is the wrong one
			}
			f.code, f.goes = WarnEmergencyElsewhere, goes
		}
		f.unsure = !written && (!elsewhere || v.Emergency == nil)
		if by >= 0 {
			f.by, f.change = v.Routing[by].Name, !v.fitsBefore(by, t.Name, n)
			f.failover = f.change && len(v.Routing[by].FailoverOn) > 0
		}
		out = append(out, f)
	}
	return out
}

// sendsBack follows a call from trunk k for each classification rule that may admit it, and gives the first rule that offers it to that trunk first (-1: no rule
// takes it, and the first trunk of the safety net is the one it came from).
func (v emergencyView) sendsBack(k int, takes []bool, open int, first string) (by int, back bool) {
	t := v.Trunks[k].Name
	for _, class := range v.origins[k] {
		at := open
		for _, i := range v.naming[k] {
			if open >= 0 && i > open {
				break
			}
			r := v.Routing[i]
			if takes[i] && (slices.Contains(r.FromTrunks, t) || (class != "" && slices.Contains(r.FromRules, class))) {
				at = i
				break
			}
		}
		switch {
		case at < 0 && first == t:
			if !back {
				by = -1
			}
			back = true
		case at >= 0 && v.Routing[at].To[0] == t:
			if !back || by < 0 || at < by {
				by = at
			}
			back = true
		}
	}
	return by, back
}

// fitsBefore says whether a rule for calls to n from the trunk can be put before rule at: not when a later rule could then never be reached.
func (v emergencyView) fitsBefore(at int, trunk, n string) bool {
	added := RoutingRule{Pattern: n, FromTrunks: []string{trunk}}
	p := added.Numbers()
	for i := at; i < len(v.Routing); i++ {
		if !slices.Contains(v.Routing[i].FromTrunks, trunk) || !p.Covers(v.patterns[i]) {
			continue
		}
		earlier := slices.Insert(slices.Clone(v.Routing[:i]), at, added)
		if unreachable(earlier, v.Routing[i], v.emergencyNumbers()) {
			return false
		}
	}
	return true
}

// faultOf fills in what the configuration shows about the other calls of trunk k.
func (v emergencyView) faultOf(code string, k int, n string, takes []bool) emergencyFault {
	t := v.Trunks[k]
	f := emergencyFault{code: code, trunk: t.Name}
	// a rule for other numbers shows nothing: it may be the one for the fax
	for _, i := range v.naming[k] {
		if r := v.Routing[i]; r.To[0] != t.Name && v.patterns[i].Match(n) {
			f.to = r.To[0]
			if !takes[i] {
				f.misses, f.parallel = r.Name, r.Parallel()
			}
			break
		}
	}
	if f.to == "" && len(v.Trunks) == 2 {
		f.to = v.Trunks[1-k].Name
	}
	addresses := v.SIPAddresses(t)
	f.noSource = len(addresses) == 0
	for _, a := range addresses {
		for _, o := range v.senders[v.sender(t, a)] {
			if o != k && f.twin == "" {
				f.twin = v.Trunks[o].Name
			}
		}
	}
	return f
}

// byLocation says whether a call to n from an eligible source is routed by location (docs/LOST.md), which asks neither the rules nor the routes.
func (c Config) byLocation(n string) bool {
	return c.LoST != nil && c.Emergency != nil && slices.Contains(c.Emergency.Numbers, n)
}

// located says whether the calls of trunk k to a number that byLocation holds for are routed by location: the trunk may also have them follow the rules.
func (v emergencyView) located(k int) bool { return v.eligible(k) && !v.Trunks[k].EmergencyByRules }

// eligible says whether trunk k may mark its calls as emergencies: only an address written in the configuration may.
func (v emergencyView) eligible(k int) bool { return len(v.SIPAddresses(v.Trunks[k])) > 0 }

// allLocated says whether the calls of everyone who may send one are routed by location: also the allowed sources and those a classification rule admits.
func (v emergencyView) allLocated() bool {
	if v.LoST == nil || v.Emergency == nil {
		return false
	}
	known := map[string]bool{}
	for _, t := range v.Trunks {
		addresses := v.SIPAddresses(t)
		if len(addresses) == 0 || t.EmergencyByRules {
			return false
		}
		for _, a := range addresses {
			known[a] = true
		}
	}
	if len(v.Security.AllowedSources) > 0 && (v.Emergency.Mode() != EmergencyFromTrunksAndAllowed || len(v.Security.Hosts()) > 0) {
		return false
	}
	for _, r := range v.Classification {
		if r.Action == ClassAllow && (len(r.Sources) == 0 || slices.ContainsFunc(r.Sources, func(s string) bool { return !known[CanonicalHost(s)] })) {
			return false
		}
	}
	return true
}

// defaultTrunkWarning tells that a call routed by location goes back to its source when the location query gives no answer: lost.default_trunk is that source.
// No rule takes such a call, so none cures it. It is a note unless a rule sends the trunk's other calls elsewhere, which shows that calls come in from it.
func (v emergencyView) defaultTrunkWarning() []Warning {
	if v.LoST == nil || v.Emergency == nil {
		return nil
	}
	k := slices.IndexFunc(v.Trunks, func(t Trunk) bool { return t.Name == v.LoST.DefaultTrunk })
	if k < 0 || !v.eligible(k) || len(v.origins[k]) == 0 {
		return nil
	}
	name, call, rules := v.Trunks[k].Name, "An emergency call", " A routing rule does not take these calls."
	switch {
	case v.Trunks[k].EmergencyByRules:
		call = "A call for a service URN (urn:service:sos)"
	case len(v.Emergency.Numbers) > 0 && v.selectableBySource(v.Trunks[k]) == nil:
		rules = fmt.Sprintf(" A routing rule does not take these calls, unless emergency_by_rules is on for %q: then it takes those to a number.", name)
	}
	w := Warning{Code: WarnEmergencyBack, Level: LevelNote,
		Text: fmt.Sprintf("%s that comes in from trunk %q is routed by location, and goes back to %q when the location query gives no answer: lost.default_trunk names it.", call, name, name),
		Do:   fmt.Sprintf("Nothing, if %q never sends you such calls. Otherwise name another trunk in lost.default_trunk.", name) + rules}
	if slices.ContainsFunc(v.naming[k], func(i int) bool { return v.Routing[i].To[0] != name }) {
		w.Level, w.Do = LevelWarning, "Name another trunk in lost.default_trunk, the one that should answer these calls."+rules
	}
	return []Warning{w}
}

// warning puts the fault in words, for the numbers that have it.
func (f emergencyFault) warning(numbers []string) Warning {
	all := strings.Join(numbers, ", ")
	level := LevelWarning
	var text, do strings.Builder
	if f.code == WarnEmergencyNoRoute {
		fmt.Fprintf(&text, "No route and no routing rule is written for %s. The safety net offers such a call to the trunks in the order they are written, first to %q.", all, f.trunk)
		switch {
		case f.noReturn:
		case f.goes != "":
			fmt.Fprintf(&text, " A call that came in from trunk %q itself is offered to %q first.", f.trunk, f.goes)
		default:
			fmt.Fprintf(&text, " A call that came in from trunk %q is offered back to it first.", f.trunk)
		}
		fmt.Fprintf(&do, "Add a route to the trunk that should take these calls (prefix %s).", quoted(numbers))
		if !f.noReturn {
			fmt.Fprintf(&do, " If %q itself sends you such calls (an ESInet or a selective router does), add a routing rule for them: %s", f.trunk, f.rule(numbers))
		}
	} else {
		if f.goes != "" {
			fmt.Fprintf(&text, "A call to %s that comes in from trunk %q is offered to %q first", all, f.trunk, f.goes)
		} else {
			fmt.Fprintf(&text, "A call to %s that comes in from trunk %q is offered back to %q first", all, f.trunk, f.trunk)
		}
		if f.by != "" {
			fmt.Fprintf(&text, ": routing rule %q sends it there.", f.by)
		} else {
			text.WriteString(": no routing rule for such a call from this trunk is written.")
		}
		if f.unsure {
			level = LevelNote
			fmt.Fprintf(&do, "Nothing, if %q never sends you such calls (a carrier does not, an ESInet or a selective router does). Otherwise: ", f.trunk)
		}
		switch {
		case f.change:
			fmt.Fprintf(&do, "Change rule %q: %s", f.by, f.dest())
			if f.failover {
				do.WriteString(", without failover_on")
			}
			do.WriteString(".")
		case f.by != "":
			fmt.Fprintf(&do, "Add a routing rule before rule %q: %s", f.by, f.rule(numbers))
		default:
			fmt.Fprintf(&do, "Add a routing rule: %s", f.rule(numbers))
		}
	}
	if f.misses != "" {
		why := "its prefix or pattern is not written for the number, digit for digit"
		if f.parallel {
			why = "it rings its trunks at once"
		}
		fmt.Fprintf(&text, " Rule %q does not take emergency calls, because %s.", f.misses, why)
	}
	return Warning{Code: f.code, Level: level, Text: text.String(), Do: do.String()}
}

func (f emergencyFault) dest() string {
	if f.to == "" {
		return "to: the trunk that should answer them"
	}
	return fmt.Sprintf("to [%q]", f.to)
}

// rule is the routing rule to add, as the fields of the configuration. It has the number as its pattern, so that it takes no other call.
func (f emergencyFault) rule(numbers []string) string {
	out := fmt.Sprintf("pattern %s, from_trunks [%q], %s.", quoted(numbers), f.trunk, f.dest())
	if len(numbers) > 1 {
		out += " A rule or route holds one number, so write one for each."
	}
	switch {
	case f.noSource:
		out += fmt.Sprintf(" List the addresses of %q under its sources first: from_trunks cannot name it without.", f.trunk)
	case f.twin != "":
		out += fmt.Sprintf(" First give %q an address of its own: trunk %q sends from the same address, and from_trunks cannot name a trunk that is not told apart.", f.trunk, f.twin)
	}
	return out
}

// cutShort joins a list, with the number of the rest after the first maxNamed.
func cutShort(items []string) string {
	if n := len(items) - maxNamed; n > 0 {
		items = append(slices.Clone(items[:maxNamed]), fmt.Sprintf("and %d more", n))
	}
	return strings.Join(items, ", ")
}

func quoted(names []string) string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, strconv.Quote(n))
	}
	return strings.Join(out, ", ")
}

// maxNamed is how many trunks a note names.
const maxNamed = 5

// fallbackNotes tell, once for each number (numbers that share it together), which trunks an emergency call does not move on to when its first one fails. chains
// is where a call to each number goes that no rule takes, empty when all of them are routed by location.
func (c Config) fallbackNotes(chains map[string][]string) []Warning {
	type gap struct {
		head, out     string
		media, length bool // why: the media of some differs, the chain is full before some
	}
	var gaps []gap
	numbers := map[gap][]string{}
	for _, n := range c.emergencyNumbers() {
		in := chains[n]
		if len(in) == 0 {
			continue // the LoST answer and lost.default_trunk say where it goes
		}
		head := slices.IndexFunc(c.Trunks, func(t Trunk) bool { return t.Name == in[0] })
		var left []string
		g := gap{head: in[0]}
		for _, t := range c.Trunks {
			if slices.Contains(in, t.Name) {
				continue
			}
			why := fmt.Sprintf("a call is tried on at most %d trunks", MaxEmergencyChain)
			if ok, differs := c.canFollow(c.Trunks[head], t); !ok {
				why, g.media = "it differs in "+differs, true
			} else {
				g.length = true
			}
			left = append(left, fmt.Sprintf("%q (%s)", t.Name, why))
		}
		if len(left) == 0 {
			continue
		}
		g.out = cutShort(left)
		if _, ok := numbers[g]; !ok {
			gaps = append(gaps, g)
		}
		numbers[g] = append(numbers[g], n)
	}
	var out []Warning
	for _, g := range gaps {
		do := "Nothing, if it should not go there."
		if g.media {
			do += fmt.Sprintf(" Otherwise give such a trunk the same codecs, media security, media address and address family as %q: a call that moves on keeps its media.", g.head)
		}
		if g.length {
			do += " A trunk that a route or a rule written for the number names comes before the others."
		}
		out = append(out, Warning{Code: WarnEmergencyNoFallback, Level: LevelNote,
			Text: fmt.Sprintf("A call to %s that trunk %q does not take does not move on to %s.", strings.Join(numbers[g], ", "), g.head, g.out),
			Do:   do})
	}
	return out
}
