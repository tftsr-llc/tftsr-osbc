// Package config is the SBC's configuration model. It is the single source of
// truth that the API, CLI and GUI edit and the renderers turn into Kamailio,
// RTPEngine and firewall files. Every value that is later written into a
// generated file is validated here against a strict allow-list, so a renderer
// never has to escape and a hostile value cannot inject config.
package config

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// Limits.
const (
	MaxTrunks = 1000
	MaxRoutes = 1000 // dispatch is a linear regex chain; move to mtree/dialplan before raising
)

// ErrInvalid wraps every validation failure.
var ErrInvalid = errors.New("config: invalid")

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

var (
	nameRe     = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	prefixRe   = regexp.MustCompile(`^[0-9]{1,32}$`)
	hostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
)

// Config is the whole SBC configuration.
type Config struct {
	Listen    Listen    `json:"listen"`
	RTPEngine RTPEngine `json:"rtpengine"`
	Trunks    []Trunk   `json:"trunks"`
	Routes    []Route   `json:"routes"`
	Timers    Timers    `json:"timers"`
}

// Timers are the call-handling limits. The zero value means "use the default".
type Timers struct {
	// RingSeconds is how long a call may ring or queue before the SBC gives up on it
	// (default 300). A PSAP may legitimately queue a call far longer than an enterprise.
	RingSeconds int `json:"ring_seconds"`
	// MaxCallSeconds caps the length of an answered call (default 12 h). After it Kamailio
	// forgets the call, so long incidents need a larger value.
	MaxCallSeconds int `json:"max_call_seconds"`
}

// Timer defaults and bounds.
const (
	DefaultRingSeconds    = 300
	DefaultMaxCallSeconds = 43200
	MinRingSeconds        = 30
	MaxRingSeconds        = 3600
	MinMaxCallSeconds     = 3600
	MaxMaxCallSeconds     = 172800
)

// Ring returns the ring timeout in seconds, applying the default.
func (t Timers) Ring() int {
	if t.RingSeconds == 0 {
		return DefaultRingSeconds
	}
	return t.RingSeconds
}

// MaxCall returns the answered-call cap in seconds, applying the default.
func (t Timers) MaxCall() int {
	if t.MaxCallSeconds == 0 {
		return DefaultMaxCallSeconds
	}
	return t.MaxCallSeconds
}

func (t Timers) validate() error {
	if r := t.Ring(); t.RingSeconds < 0 || r < MinRingSeconds || r > MaxRingSeconds {
		return bad("ring_seconds must be %d-%d", MinRingSeconds, MaxRingSeconds)
	}
	if m := t.MaxCall(); t.MaxCallSeconds < 0 || m < MinMaxCallSeconds || m > MaxMaxCallSeconds {
		return bad("max_call_seconds must be %d-%d", MinMaxCallSeconds, MaxMaxCallSeconds)
	}
	return nil
}

// Listen describes the SIP listeners. A zero port disables that transport.
type Listen struct {
	Address string `json:"address"` // IP address to bind and advertise
	UDPPort int    `json:"udp_port"`
	TCPPort int    `json:"tcp_port"`
	TLSPort int    `json:"tls_port"`
}

// RTPEngine locates the media relay's ng control socket, e.g. udp:127.0.0.1:22222.
type RTPEngine struct {
	Socket string `json:"socket"`
	// MediaAddresses are the addresses RTPEngine advertises in the SDP it writes (the interface= lines of
	// rtpengine.conf). The SBC checks every SDP it is about to send against them and refuses one that
	// still carries any other media address, whatever RTPEngine reported.
	MediaAddresses []string `json:"media_addresses"`
}

// MaxMediaAddresses bounds RTPEngine.MediaAddresses.
const MaxMediaAddresses = 8

// Trunk is a SIP peer the SBC can send calls to.
type Trunk struct {
	Name      string `json:"name"`
	Host      string `json:"host"` // IP address or hostname
	Port      int    `json:"port"`
	Transport string `json:"transport"` // udp, tcp or tls
	// Sources lists the addresses the trunk sends from, when they differ from Host (a carrier that
	// answers from several addresses, or a hostname trunk). An IP-literal trunk with no Sources
	// is trusted from its own address only. A hostname trunk with none is pinned to the address
	// of the first provisional or final reply it sends, which is weaker: list its Sources.
	Sources []string `json:"sources,omitempty"`
}

// MaxSources bounds Trunk.Sources.
const MaxSources = 8

// CanonicalHost returns an IP literal in the form Kamailio reports sender addresses in
// (RFC 5952: lower case, zero runs compressed), and any other host unchanged. Comparing
// strings of different forms (FD00:77::30 against fd00:77::30) would never match.
func CanonicalHost(h string) string {
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return h
}

// Route sends numbers starting with Prefix to a trunk. Longest prefix wins.
type Route struct {
	Name   string `json:"name"`
	Prefix string `json:"prefix"` // digits only
	Trunk  string `json:"trunk"`
}

func validPort(p int) bool { return p >= 1 && p <= 65535 }

// usableIP reports whether ip is an address a peer or listener may use. It
// rejects the unspecified and multicast addresses and IPv4-mapped IPv6 forms
// (whose meaning differs between components), and loopback unless allowed.
func usableIP(s string, allowLoopback bool) bool {
	ip := net.ParseIP(s) // rejects IPv6 zones
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if strings.Contains(s, ":") && ip.To4() != nil { // ::ffff:a.b.c.d
		return false
	}
	return allowLoopback || !ip.IsLoopback()
}

// validHost accepts a usable IP address or a DNS hostname. Hostnames whose
// last label is all digits are rejected: resolvers differ on whether "1.2.3"
// or "01.2.3.4" mean an address, so what an admin sees could differ from what
// is dialled.
func validHost(h string, allowLoopback bool) bool {
	if net.ParseIP(h) != nil {
		return usableIP(h, allowLoopback)
	}
	if len(h) > 253 || !hostnameRe.MatchString(h) {
		return false
	}
	labels := strings.Split(h, ".")
	if allDigits(labels[len(labels)-1]) {
		return false
	}
	if !allowLoopback && (strings.EqualFold(h, "localhost") || strings.HasSuffix(strings.ToLower(h), ".localhost")) {
		return false
	}
	return true
}

// isV6 reports whether an IP literal is IPv6. Callers pass validated literals.
func isV6(ip string) bool { return strings.Contains(ip, ":") }

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// Validate checks the whole configuration. It returns an error wrapping
// ErrInvalid for the first problem found.
func (c Config) Validate() error {
	if err := c.Listen.validate(); err != nil {
		return err
	}
	if err := c.RTPEngine.validate(); err != nil {
		return err
	}
	if err := c.Timers.validate(); err != nil {
		return err
	}
	if len(c.Trunks) > MaxTrunks {
		return bad("more than %d trunks", MaxTrunks)
	}
	if len(c.Routes) > MaxRoutes {
		return bad("more than %d routes", MaxRoutes)
	}
	trunks := map[string]bool{}
	for _, t := range c.Trunks {
		if err := t.validate(); err != nil {
			return err
		}
		if net.ParseIP(t.Host) != nil && isV6(t.Host) != isV6(c.Listen.Address) {
			return bad("trunk %q address family differs from the listener", t.Name)
		}
		for _, src := range t.Sources {
			if isV6(src) != isV6(c.Listen.Address) {
				return bad("trunk %q source %q address family differs from the listener", t.Name, src)
			}
		}
		if trunks[t.Name] {
			return bad("duplicate trunk name %q", t.Name)
		}
		trunks[t.Name] = true
	}
	names, prefixes := map[string]bool{}, map[string]bool{}
	for _, r := range c.Routes {
		if err := r.validate(); err != nil {
			return err
		}
		if !trunks[r.Trunk] {
			return bad("route %q refers to unknown trunk %q", r.Name, r.Trunk)
		}
		if names[r.Name] {
			return bad("duplicate route name %q", r.Name)
		}
		if prefixes[r.Prefix] {
			return bad("duplicate route prefix %q", r.Prefix)
		}
		names[r.Name], prefixes[r.Prefix] = true, true
	}
	return nil
}

func (l Listen) validate() error {
	if !usableIP(l.Address, true) {
		return bad("listen address must be a specific unicast IP address")
	}
	for _, p := range []int{l.UDPPort, l.TCPPort, l.TLSPort} {
		if p != 0 && !validPort(p) {
			return bad("listen port %d out of range", p)
		}
	}
	if l.UDPPort == 0 && l.TCPPort == 0 && l.TLSPort == 0 {
		return bad("at least one listen port is required")
	}
	return nil
}

// validate accepts only the canonical form udp:HOST:PORT with an IPv4 address
// or hostname. Other forms (tcp, bracketed IPv6) are accepted by Validate-style
// parsers but ignored by Kamailio's rtpengine module, which would then run
// without a media relay, so they are rejected here.
func (r RTPEngine) validate() error {
	rest, ok := strings.CutPrefix(r.Socket, "udp:")
	if !ok {
		return bad("rtpengine socket must be udp:HOST:PORT")
	}
	i := strings.LastIndex(rest, ":")
	if i < 0 {
		return bad("rtpengine socket must be udp:HOST:PORT")
	}
	host, port := rest[:i], rest[i+1:]
	if strings.Contains(host, ":") || !validHost(host, true) {
		return bad("rtpengine socket host must be an IPv4 address or hostname")
	}
	p, err := strconv.Atoi(port)
	if err != nil || !validPort(p) || strconv.Itoa(p) != port {
		return bad("rtpengine socket port is invalid")
	}
	if n := len(r.MediaAddresses); n == 0 || n > MaxMediaAddresses {
		return bad("rtpengine media_addresses needs 1 to %d addresses", MaxMediaAddresses)
	}
	seen := map[string]bool{}
	for _, a := range r.MediaAddresses {
		ip := net.ParseIP(a)
		if ip == nil || a != strings.TrimSpace(a) || ip.IsUnspecified() || ip.IsMulticast() || (ip.To4() != nil && strings.Contains(a, ":")) {
			return bad("rtpengine media address %q must be a specific unicast IP literal", a)
		}
		if seen[ip.String()] {
			return bad("rtpengine media address %q is listed twice", a)
		}
		seen[ip.String()] = true
	}
	return nil
}

func (t Trunk) validate() error {
	switch {
	case !nameRe.MatchString(t.Name):
		return bad("trunk name %q must match %s", t.Name, nameRe)
	case !validHost(t.Host, false):
		return bad("trunk %q host is invalid", t.Name)
	case !validPort(t.Port):
		return bad("trunk %q port is out of range", t.Name)
	case t.Transport != "udp" && t.Transport != "tcp" && t.Transport != "tls":
		return bad("trunk %q transport must be udp, tcp or tls", t.Name)
	case len(t.Sources) > MaxSources:
		return bad("trunk %q has more than %d sources", t.Name, MaxSources)
	}
	seen := map[string]bool{}
	for _, src := range t.Sources {
		if net.ParseIP(src) == nil || !usableIP(src, false) {
			return bad("trunk %q source %q must be a specific, non-loopback IP address", t.Name, src)
		}
		if c := CanonicalHost(src); seen[c] {
			return bad("trunk %q lists source %q twice", t.Name, src)
		} else {
			seen[c] = true
		}
	}
	return nil
}

func (r Route) validate() error {
	switch {
	case !nameRe.MatchString(r.Name):
		return bad("route name %q must match %s", r.Name, nameRe)
	case !prefixRe.MatchString(r.Prefix):
		return bad("route %q prefix must be 1-32 digits", r.Name)
	}
	return nil
}
