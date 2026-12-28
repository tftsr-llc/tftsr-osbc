// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// The choices of media_source: from where the media relay takes the packets of a side of a call. What each gives and costs was measured at the relay this
// product ships (internal/relay, TestMediaSourceAtTheRelay) and is told in docs/NETWORK.md. No choice is right for every peer, and all but the first can silence
// one it does not fit, so the default is any.
const (
	// MediaSourceAny takes them from anywhere. The relay learns where the party really is and sends there.
	MediaSourceAny = "any"
	// MediaSourceLearned takes them only from the address that was learned, until the next description of the media (a re-INVITE).
	MediaSourceLearned = "learned"
	// MediaSourceSignalled takes them only from the address and port the party signalled; nothing is learned.
	MediaSourceSignalled = "signalled"
	// MediaSourceFollow takes them from anywhere and sends to wherever the last came from.
	MediaSourceFollow = "follow"
)

// MaxMediaNetworks bounds media_networks, of a trunk and of the security section.
const MaxMediaNetworks = 64

// MediaSourceFlags are the words that make the choice at the media relay. They speak for the side that sent the message they go with, so they belong in every
// message with a description that comes from that side, and in none from the other.
func MediaSourceFlags(choice string) string {
	switch choice {
	case MediaSourceLearned:
		return "strict-source"
	case MediaSourceSignalled:
		return "endpoint-learning-off strict-source"
	case MediaSourceFollow:
		return "media-handover"
	}
	return ""
}

func validMediaSource(s string) bool {
	return s == "" || s == MediaSourceAny || s == MediaSourceLearned || s == MediaSourceSignalled || s == MediaSourceFollow
}

// UsesMediaSource says whether any side of any call has a choice other than any.
func (c Config) UsesMediaSource() bool {
	return MediaSourceFlags(c.Security.MediaSource) != "" || slices.ContainsFunc(c.Trunks, func(t Trunk) bool { return MediaSourceFlags(t.MediaSource) != "" })
}

// CallerMediaFlags are the words for a call that comes in from the trunk. Trunks that send from the same address (on the same listener) cannot be told apart: when
// they do not agree, their calls are taken from anywhere, because a wrong choice silences a party.
func (c Config) CallerMediaFlags(t Trunk) string {
	words := MediaSourceFlags(t.MediaSource)
	multi := len(c.Listen.All()) > 1
	for _, o := range c.Trunks {
		if o.Name == t.Name || (multi && o.Local(c.Listen) != t.Local(c.Listen)) || MediaSourceFlags(o.MediaSource) == words {
			continue
		}
		if c.sharesSource(t, o) {
			return ""
		}
	}
	return words
}

func validMediaNetworks(who string, list []string, family func(v6 bool) bool) error {
	if len(list) > MaxMediaNetworks {
		return bad("%s has more than %d media_networks", who, MaxMediaNetworks)
	}
	seen := map[string]bool{}
	for _, s := range list {
		n, _, err := parseSource(s)
		if err != nil || n == nil {
			return bad("%s: media network %q must be an IP address or a CIDR with no host bits set", who, s)
		}
		if ones, _ := n.Mask.Size(); ones == 0 {
			return bad("%s: media network %q is every address: leave the list empty for that", who, s)
		}
		if !family(n.IP.To4() == nil) {
			return bad("%s: media network %q is of an address family its media does not use", who, s)
		}
		if seen[n.String()] {
			return bad("%s lists media network %q twice", who, s)
		}
		seen[n.String()] = true
	}
	return nil
}

func (c Config) validateMediaSource() error {
	if !validMediaSource(c.Security.MediaSource) {
		return bad("security.media_source must be any, learned, signalled or follow")
	}
	v4, v6 := c.Listen.families()
	if err := validMediaNetworks("security", c.Security.MediaNetworks, func(six bool) bool { return (six && v6) || (!six && v4) }); err != nil {
		return err
	}
	if c.Security.MediaFromSIP && slices.ContainsFunc(c.Classification, func(r ClassificationRule) bool { return r.Action == ClassAllow && len(r.Sources) == 0 }) {
		return bad("security.media_from_sip_addresses needs the sources of every allow rule: a rule that admits by the certificate alone does not say where the audio comes from (use security.media_networks)")
	}
	for _, t := range c.Trunks {
		if !validMediaSource(t.MediaSource) {
			return bad("trunk %q media_source must be any, learned, signalled or follow", t.Name)
		}
		own := isV6(t.Local(c.Listen))
		if err := validMediaNetworks("trunk \""+t.Name+"\"", t.MediaNetworks, func(six bool) bool { return six == own }); err != nil {
			return err
		}
		if MediaSourceFlags(c.Security.MediaSource) != "" && len(t.StaticAddresses()) == 0 {
			// its calls could not be told from those of the other callers, and would get a choice nobody made for them
			return bad("security.media_source %s needs the addresses of every trunk: trunk %q has a host name and no sources", c.Security.MediaSource, t.Name)
		}
	}
	return nil
}

// otherCallersAt says whether a caller that is no trunk can have its media at the media address.
func (c Config) otherCallersAt(media string) bool {
	at := func(listener string) bool { return c.MediaAddressFor(listener) == media }
	if len(c.Security.AllowedSources) > 0 && slices.ContainsFunc(c.Listen.All(), at) {
		return true
	}
	return slices.ContainsFunc(c.Classification, func(r ClassificationRule) bool {
		if r.Action != ClassAllow {
			return false
		}
		if r.LocalAddress != "" {
			return at(CanonicalHost(r.LocalAddress))
		}
		return slices.ContainsFunc(c.Listen.All(), at)
	})
}

// mediaAt says whether the trunk can have media at one of the relay's addresses: its own side of a call at the trunk's media address, and a call that comes from it
// at the media address of the listener it came in on. That is the trunk's own listener for an address that is written; an address its host name resolved to is
// trusted on every listener (route[SRC_TRUSTED]).
func (c Config) mediaAt(t Trunk, media string) bool {
	if t.MediaOf(c) == media {
		return true
	}
	listeners := []string{t.Local(c.Listen)}
	if net.ParseIP(t.Host) == nil {
		listeners = c.Listen.All()
	}
	return slices.ContainsFunc(listeners, func(l string) bool { return c.MediaAddressFor(l) == media })
}

// MediaPeer is what else is let in at a media address beside the networks of MediaPeers: a host name (its addresses, which the media filter looks up) or a
// network that is let in from some source ports only.
type MediaPeer struct {
	Network string
	Host    string
	Ports   []PortRange // empty for any
}

func (p MediaPeer) String() string {
	s := p.Network + p.Host
	for k, r := range p.Ports {
		if k == 0 {
			s += " ports " + r.String()
		} else {
			s += "," + r.String()
		}
	}
	return s
}

// mediaList gathers what may send media to one address of the relay.
type mediaList struct {
	six   bool
	nets  []netip.Prefix
	extra []MediaPeer
	n     int // what was taken since the count was set to 0
}

func (l *mediaList) network(s string, ports []PortRange) {
	n, _, err := parseSource(s)
	if err != nil || n == nil || (n.IP.To4() == nil) != l.six {
		return
	}
	p, err := netip.ParsePrefix(n.String())
	if err != nil {
		return
	}
	l.n++
	if len(ports) > 0 {
		l.add(MediaPeer{Network: p.String(), Ports: ports})
		return
	}
	l.nets = append(l.nets, p)
}

func (l *mediaList) host(name string, ports []PortRange) {
	l.n++
	l.add(MediaPeer{Host: strings.ToLower(name), Ports: ports})
}

func (l *mediaList) add(p MediaPeer) {
	if !slices.ContainsFunc(l.extra, func(o MediaPeer) bool { return o.String() == p.String() }) {
		l.extra = append(l.extra, p)
	}
}

// source takes an address, a CIDR or a host name, from any source port.
func (l *mediaList) source(s string) {
	if n, host, err := parseSource(s); err == nil && n == nil {
		l.host(host, nil)
		return
	}
	l.network(s, nil)
}

// member takes an entry of a proxy set. Its ports are those of its media only when it is not for SIP too: the ports of an element that carries SIP are those of
// signalling, and media has ports of its own.
func (l *mediaList) member(m TrustedAddress) {
	ports := mergePorts(m.Ports)
	if m.Protocols&ProtoSIP != 0 {
		ports = nil
	}
	if m.Host != "" {
		l.host(m.Host, ports)
		return
	}
	l.network(m.Network.String(), ports)
}

// mergePorts are the ranges in order, those that touch or overlap as one.
func mergePorts(ports []PortRange) []PortRange {
	sorted := slices.SortedFunc(slices.Values(ports), func(a, b PortRange) int { return a.From - b.From })
	var out []PortRange
	for _, r := range sorted {
		if k := len(out) - 1; k >= 0 && r.From <= out[k].To+1 {
			out[k].To = max(out[k].To, r.To)
			continue
		}
		out = append(out, r)
	}
	return out
}

// mediaStated says whether the trunk says where its audio comes from.
func (t Trunk) mediaStated() bool { return len(t.MediaNetworks) > 0 || t.MediaFromSIP }

// trunkMedia takes what a trunk that says where its audio comes from lets in.
func (c Config) trunkMedia(l *mediaList, t Trunk) {
	for _, s := range t.MediaNetworks {
		l.network(s, nil)
	}
	if t.MediaFromSIP {
		for _, s := range t.StaticAddresses() {
			l.network(s, nil)
		}
		if t.Host != "" { // a SIP address also when sources are listed beside it
			l.source(t.Host)
		}
		for _, a := range t.Alternates {
			l.source(a.Host)
		}
	}
	for _, m := range c.Members(t) {
		if m.Protocols&ProtoMedia != 0 || t.MediaFromSIP && m.Protocols&ProtoSIP != 0 {
			l.member(m)
		}
	}
}

// otherMedia takes what security says of the audio of the callers that are no trunk.
func (c Config) otherMedia(l *mediaList) {
	// anyone may call and their audio is said to come from where they call from: that is everybody, so the ports stay open (and it is said, mediaWarnings)
	if slices.ContainsFunc(c.anyone(), func(a anyoneSource) bool { return a.six == l.six }) && c.Security.MediaFromSIP {
		return
	}
	for _, s := range c.Security.MediaNetworks {
		l.network(s, nil)
	}
	if !c.Security.MediaFromSIP {
		return
	}
	for _, s := range c.Security.AllowedSources {
		l.source(s)
	}
	for _, r := range c.Classification {
		if r.Action == ClassAllow {
			for _, s := range r.Sources {
				l.source(s)
			}
		}
	}
}

func (c Config) mediaAccess(media string) (mediaList, []string) {
	l := mediaList{six: isV6(media)}
	var open []string
	for _, t := range c.Trunks {
		if !c.mediaAt(t, media) {
			continue
		}
		l.n = 0
		if t.mediaStated() {
			c.trunkMedia(&l, t)
		}
		if l.n == 0 {
			open = append(open, "trunk "+t.Name)
		}
	}
	if c.otherCallersAt(media) {
		l.n = 0
		c.otherMedia(&l)
		if l.n == 0 {
			open = append(open, "the callers that are no trunk (security.media_networks)")
		}
	}
	return l, open
}

// MediaPeers are the networks the media at one of the relay's addresses may come from, from any source port, sorted, none inside another, and what keeps that
// from being known: trunks and callers that use the address and do not say where their audio comes from. Only when open is empty are the networks, with
// MediaExtra, all of them; all are empty for an address nobody uses.
func (c Config) MediaPeers(media string) (networks, open []string) {
	l, open := c.mediaAccess(media)
	nets := l.nets
	slices.SortFunc(nets, func(a, b netip.Prefix) int {
		if a.Bits() != b.Bits() {
			return a.Bits() - b.Bits()
		}
		return a.Addr().Compare(b.Addr())
	})
	var kept []netip.Prefix
	for _, p := range nets { // wide ones first: nftables refuses a set whose networks overlap
		if !slices.ContainsFunc(kept, func(k netip.Prefix) bool { return k.Contains(p.Addr()) }) {
			kept = append(kept, p)
		}
	}
	slices.SortFunc(kept, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	for _, p := range kept {
		networks = append(networks, p.String())
	}
	return networks, open
}

// MediaExtra is the rest of what MediaPeers lets in: host names and networks limited to source ports, in a fixed order.
func (c Config) MediaExtra(media string) []MediaPeer {
	l, _ := c.mediaAccess(media)
	slices.SortFunc(l.extra, func(a, b MediaPeer) int { return strings.Compare(a.String(), b.String()) })
	return l.extra
}

// MediaUnstated names the trunks that do not say where their audio comes from, and security when callers that are no trunk may call and it does not. A commit
// is refused while there is one; a stored configuration with one still runs, its media ports open as before.
func (c Config) MediaUnstated() []string {
	var out []string
	for _, t := range c.Trunks {
		if !t.mediaStated() {
			out = append(out, "trunk "+t.Name)
		}
	}
	if len(c.Security.MediaNetworks) == 0 && !c.Security.MediaFromSIP && slices.ContainsFunc(c.Realms(), c.otherCallersAt) {
		out = append(out, "security")
	}
	return out
}

// anyoneSource is a source of the callers that are no trunk that is every address of a family.
type anyoneSource struct {
	what string
	six  bool
}

func (c Config) anyone() []anyoneSource {
	var out []anyoneSource
	add := func(where string, sources []string) {
		for _, s := range sources {
			if n, _, err := parseSource(s); err == nil && n != nil {
				if ones, _ := n.Mask.Size(); ones == 0 {
					out = append(out, anyoneSource{where + " " + s, n.IP.To4() == nil})
				}
			}
		}
	}
	add("security.allowed_sources", c.Security.AllowedSources)
	for _, r := range c.Classification {
		if r.Action == ClassAllow {
			add("classification rule "+r.Name, r.Sources)
		}
	}
	return out
}

// MediaAnyone names the sources that are every address while security.media_from_sip_addresses says that audio comes from the sources: a filter that would let
// everything in. A commit is refused while there is one; SIP takes anyone as it is written, and a stored configuration runs with its media ports open.
func (c Config) MediaAnyone() []string {
	if !c.Security.MediaFromSIP {
		return nil
	}
	var out []string
	for _, a := range c.anyone() {
		out = append(out, a.what)
	}
	return out
}

// relayElsewhere says whether the media relay is on another host than this one.
func (c Config) relayElsewhere() bool {
	host, _, _ := strings.Cut(strings.TrimPrefix(c.RTPEngine.Socket, "udp:"), ":")
	ip := net.ParseIP(host)
	return host != "" && !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback())
}

// unheardDestinations are the trunks that send calls to an element of a proxy set from which no audio is let in at a media address the trunk uses. An address that
// is open lets everything in, and so does an SBC whose own firewall does not limit the media ports (mediaWarnings says that).
func (c Config) unheardDestinations() []string {
	if len(c.Interfaces) == 0 || c.relayElsewhere() {
		return nil
	}
	var out []string
	for _, t := range c.Trunks {
		destinations := c.ProxyDestinations(t)
		if len(destinations) == 0 {
			continue
		}
		if slices.ContainsFunc(c.Realms(), func(media string) bool {
			if !c.mediaAt(t, media) {
				return false
			}
			l, open := c.mediaAccess(media)
			return len(open) == 0 && slices.ContainsFunc(destinations, func(d Alternate) bool { return !l.admits(d.Host) })
		}) {
			out = append(out, "trunk "+t.Name)
		}
	}
	return out
}

// admits says whether the audio from an address or a host name is let in. An address of the other family has no audio at this media address.
func (l mediaList) admits(host string) bool {
	a, err := netip.ParseAddr(host)
	if err != nil {
		return slices.ContainsFunc(l.extra, func(p MediaPeer) bool { return strings.EqualFold(p.Host, host) })
	}
	if a.Is6() != l.six {
		return true
	}
	holds := func(p netip.Prefix) bool { return p.Contains(a) }
	return slices.ContainsFunc(l.nets, holds) || slices.ContainsFunc(l.extra, func(p MediaPeer) bool {
		n, err := netip.ParsePrefix(p.Network)
		return err == nil && holds(n)
	})
}

// mediaWarnings tell where media_networks do not limit the ports although somebody wrote them, where learned can fix on a stranger, and where a choice can cost
// an emergency call its audio.
func (c Config) mediaWarnings() []Warning {
	var out []Warning
	if unstated := c.MediaUnstated(); len(unstated) > 0 {
		out = append(out, Warning{Code: WarnMediaNotStated, Level: LevelWarning,
			Text: "Nothing says where the audio of " + strings.Join(shorten(unstated), ", ") + " comes from, so the media ports they use stay open to every address. The next commit is refused until each says it.",
			Do:   "Set media_from_sip_addresses where the audio comes from the SIP addresses, else list media_networks (ask the carrier for its media nodes). An address that is missing is a call with no audio, an emergency call too."})
	}
	anyone := c.MediaAnyone()
	if len(anyone) > 0 {
		out = append(out, Warning{Code: WarnMediaPortsOpen, Level: LevelWarning,
			Text: "The media ports of the callers that are no trunk stay open to every address: security.media_from_sip_addresses says their audio comes from where they call from, and " + strings.Join(shorten(anyone), ", ") + " is every address. The next commit is refused.",
			Do:   "List where their audio comes from in security.media_networks and set security.media_from_sip_addresses to false, or narrow the sources."})
	}
	switch {
	case len(c.Trunks) == 0:
	case len(c.Interfaces) == 0:
		out = append(out, Warning{Code: WarnMediaUnfiltered, Level: LevelWarning,
			Text: "There is no interfaces section, so the SBC installs no firewall: the media ports (" + strconv.Itoa(MediaPortMin) + " to " + strconv.Itoa(MediaPortMax) + ", UDP) accept packets from any address, whatever media_networks and media_from_sip_addresses say, and so do the signalling ports.",
			Do:   "Add the interfaces section, or limit these ports with a firewall in front of the SBC."})
	case c.relayElsewhere():
		out = append(out, Warning{Code: WarnMediaUnfiltered, Level: LevelWarning,
			Text: "The media relay is on another host: nothing here limits its media ports, which accept packets from any address, whatever media_networks and media_from_sip_addresses say.",
			Do:   "Limit the media ports with a firewall in front of the relay."})
	}
	asked := c.Security.MediaFromSIP || len(c.Security.MediaNetworks) > 0 || slices.ContainsFunc(c.Trunks, Trunk.mediaStated)
	exposed := map[string]bool{} // media addresses that are open to everybody
	var why []string
	unused := false
	for _, m := range c.Realms() {
		nets, open := c.MediaPeers(m)
		unused = unused || len(nets)+len(open)+len(c.MediaExtra(m)) == 0
		exposed[m] = len(open) > 0
		for _, o := range open {
			if !slices.Contains(why, o) {
				why = append(why, o)
			}
		}
	}
	if asked && len(why) > 0 && len(anyone) == 0 {
		out = append(out, Warning{Code: WarnMediaPortsOpen, Level: LevelNote,
			Text: "Some media ports stay open to every address although media_networks are written, because these use the same media address and have none: " + strings.Join(shorten(why), ", ") + ".",
			Do:   "Write media_networks for them too, when the networks their media comes from are known (for the callers that are no trunk: security.media_networks). Otherwise leave it: a network that is missing silences a call."})
	}
	if asked && unused {
		out = append(out, Warning{Code: WarnMediaUnused, Level: LevelNote,
			Text: "A media address of the relay is used by no trunk and no caller, so nothing is known about who may send to it: its media ports stay open to every address.",
			Do:   "Take the address out of rtpengine.media_addresses when nothing else, such as recording, needs it."})
	}
	if unheard := c.unheardDestinations(); len(unheard) > 0 {
		out = append(out, Warning{Code: WarnProxyMediaClosed, Level: LevelWarning,
			Text: "Calls are sent to elements of the proxy sets of " + strings.Join(shorten(unheard), ", ") + ", and the audio of one of those elements is not let in: a call it takes has no audio, an emergency call too, unless its audio comes from other addresses that are let in.",
			Do:   "Where the element sends its own audio, set media_from_sip_addresses on the trunk, or add rtp to the element's protocols, or list its address in media_networks."})
	}
	var learned, silencing, followed, follow, untold []string
	for _, t := range c.Trunks {
		who := "trunk " + t.Name
		if MediaSourceFlags(t.MediaSource) != "" && (c.CallerMediaFlags(t) == "" || net.ParseIP(t.Host) == nil && len(t.Sources) == 0) {
			untold = append(untold, who)
		}
		if t.MediaSource == MediaSourceFollow {
			follow = append(follow, who)
		}
		switch {
		case t.MediaSource == MediaSourceLearned && slices.ContainsFunc(c.Realms(), func(m string) bool { return exposed[m] && c.mediaAt(t, m) }):
			learned = append(learned, who)
		case t.MediaSource == MediaSourceSignalled: // every trunk can carry an emergency call: any trusted source can dial 911
			silencing = append(silencing, who)
		case t.MediaSource == MediaSourceFollow:
			followed = append(followed, who)
		}
	}
	if slices.ContainsFunc(c.Realms(), c.otherCallersAt) { // anybody who may call can dial an emergency number
		switch c.Security.MediaSource {
		case MediaSourceSignalled:
			silencing = append(silencing, "the callers that are no trunk")
		case MediaSourceFollow:
			followed, follow = append(followed, "the callers that are no trunk"), append(follow, "the callers that are no trunk")
		}
	}
	if len(untold) > 0 {
		out = append(out, Warning{Code: WarnMediaCallerAny, Level: LevelWarning,
			Text: "media_source is not applied to the calls that come in from " + strings.Join(shorten(untold), ", ") + ": their media is taken from anywhere (any). The trunk has a host name and no sources, or shares an address with a trunk that has another choice.",
			Do:   "Give the trunk the sources it sends from, or give the trunks that share an address the same media_source."})
	}
	if len(follow) > 0 {
		out = append(out, Warning{Code: WarnMediaFollow, Level: LevelNote,
			Text: "media_source follow is set for " + strings.Join(shorten(follow), ", ") + ". It fits only a party behind NAT whose address changes without a re-INVITE: any other party that moves is sent about half of the audio.",
			Do:   "Use any for a party that is not behind NAT, or that sends a re-INVITE when its address changes."})
	}
	if len(silencing) > 0 {
		out = append(out, Warning{Code: WarnMediaEmergency, Level: LevelWarning,
			Text: "media_source signalled is set for " + strings.Join(shorten(silencing), ", ") + ", which can carry emergency calls: a party behind NAT, or one that sends from another address or port than it signals, has no audio in either direction, on an emergency call too.",
			Do:   "Use any, and media_networks against strangers, unless it is confirmed and tested that every party sends from exactly the address and port it signals."})
	}
	if len(followed) > 0 {
		out = append(out, Warning{Code: WarnMediaEmergency, Level: LevelWarning,
			Text: "media_source follow is set for " + strings.Join(shorten(followed), ", ") + ", which can carry emergency calls: whoever reaches the media port is sent the audio of the call while he sends to it.",
			Do:   "Use any unless the party changes its media address without a re-INVITE, and write media_networks."})
	}
	if c.Security.MediaSource == MediaSourceLearned && slices.ContainsFunc(c.Realms(), func(m string) bool { return exposed[m] && c.otherCallersAt(m) }) {
		learned = append(learned, "the callers that are no trunk")
	}
	if len(learned) > 0 {
		out = append(out, Warning{Code: WarnMediaLearnedOpen, Level: LevelWarning,
			Text: "media_source learned is set for " + strings.Join(shorten(learned), ", ") + ", and the media ports are open to every address: a stranger that sends before the party does is taken for the party, which then has no audio in either direction.",
			Do:   "Write media_networks for everybody on that media address, or use signalled where the media always comes from the signalled address, or any."})
	}
	return out
}

func shorten(l []string) []string {
	if len(l) > 5 {
		return append(slices.Clone(l[:5]), "and others")
	}
	return l
}
