// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Capture sends a copy of the SBC's signalling, and the statistics of its media, to tools that monitor and troubleshoot (docs/CAPTURE.md). The section being
// present turns it on; each feed is one destination. Nothing about it is vendor specific: the first (and so far only) type of feed is HEP, the open
// protocol read by Homer and HEPIC, heplify-server, sngrep, VoIPmonitor, Wireshark and the sipcapture modules of Kamailio and OpenSIPS.
type Capture struct {
	Feeds []CaptureFeed `json:"feeds"`
}

// CaptureFeed is one destination of the copy.
type CaptureFeed struct {
	// Name is what alarms, metrics and the status call the feed: lower case letters, digits and '-'.
	Name string `json:"name"`
	// Type is the kind of feed: "hep" (HEP, versions 3 and 2).
	Type string `json:"type"`
	// Address is the receiver: a host name or address, with an optional port (9060 by default); an IPv6 address is in brackets.
	Address string `json:"address"`
	// Transport is "tls" (the default), "tcp" or "udp".
	Transport string `json:"transport,omitempty"`
	// InsecurePlaintext acknowledges that tcp and udp send the copy in the clear: it is required for them and refused for tls.
	InsecurePlaintext bool `json:"insecure_plaintext,omitempty"`
	// TLSContext names the TLS context whose ca_file verifies the receiver (tls only); its certificate and key, if any, are presented to it.
	TLSContext string `json:"tls_context,omitempty"`
	// SIP and RTCP choose what the feed carries: the SIP messages, and the RTCP statistics of the media relay.
	SIP  bool `json:"sip,omitempty"`
	RTCP bool `json:"rtcp,omitempty"`
	// IncludeBodies puts the bodies of the SIP messages (the SDP and the location of an emergency call) in the copy; without it the copy has the headers only.
	// The real message is never changed.
	IncludeBodies bool `json:"include_bodies,omitempty"`
	// HEPVersion is 3 (the default) or 2 (SIP only, udp or tcp).
	HEPVersion int `json:"hep_version,omitempty"`
	// CaptureID is the agent id the receiver sees in every packet of the feed.
	CaptureID int `json:"capture_id,omitempty"`
	// AuthKeyFile is the file that holds the password of the receiver (HEP's authentication chunk); never the password itself.
	AuthKeyFile string `json:"auth_key_file,omitempty"`
	// Interface names the link (management or service role) whose network reaches the receiver; the firewall lets traffic to the receiver leave by no other.
	// Required when the configuration has interfaces.
	Interface string `json:"interface,omitempty"`
	// MaxPPS caps the SIP messages a second the feed takes; the rest are dropped and counted.
	MaxPPS int `json:"max_pps,omitempty"`
	// AllowLocal accepts a receiver on this host (a loopback address); a link-local address or a cloud metadata service is never accepted.
	AllowLocal bool `json:"allow_local,omitempty"`
}

// Capture feed types, transports, defaults and bounds.
const (
	CaptureTypeHEP = "hep"
	CaptureTLS     = "tls"
	CaptureTCP     = "tcp"
	CaptureUDP     = "udp"

	MaxCaptureFeeds    = 4
	DefaultCapturePort = 9060
	MaxCaptureID       = 2147483647
	DefaultCapturePPS  = 1000
	MaxCapturePPS      = 20000

	// CaptureKeyDir is where a feed's key file is: a directory of its own, so that no other feature can serve it.
	CaptureKeyDir = "/etc/osbc-capture/"
)

// EffectiveTransport is the transport, applying the default.
func (f CaptureFeed) EffectiveTransport() string {
	if f.Transport == "" {
		return CaptureTLS
	}
	return f.Transport
}

// Version is the HEP version, applying the default.
func (f CaptureFeed) Version() int { return orDefault(f.HEPVersion, 3) }

// RatePPS is the cap on SIP messages a second, applying the default.
func (f CaptureFeed) RatePPS() int { return orDefault(f.MaxPPS, DefaultCapturePPS) }

var (
	captureNameRe    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	captureAddressRe = regexp.MustCompile(`^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?$`)
	captureKeyRe     = regexp.MustCompile(`^/etc/osbc-capture/[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.secret$`)
)

// CaptureHostPort splits a feed's address into its host (an IPv6 address without brackets) and port, applying the default port.
func CaptureHostPort(addr string) (host string, port int, ok bool) {
	m := captureAddressRe.FindStringSubmatch(addr)
	if m == nil || len(addr) > 300 {
		return "", 0, false
	}
	port = DefaultCapturePort
	if m[2] != "" {
		n, err := strconv.Atoi(m[2])
		if err != nil || !validPort(n) || strconv.Itoa(n) != m[2] {
			return "", 0, false
		}
		port = n
	}
	h := m[1]
	if inner, isV6 := strings.CutPrefix(h, "["); isV6 {
		inner = strings.TrimSuffix(inner, "]")
		if ip := net.ParseIP(inner); ip == nil || !strings.Contains(inner, ":") || !usableIP(inner, true) {
			return "", 0, false
		}
		return net.ParseIP(inner).String(), port, true
	}
	if !validHost(h, true) {
		return "", 0, false
	}
	return strings.ToLower(CanonicalHost(h)), port, true
}

// captureLocal says whether a host is this host or somewhere a receiver must never be: a loopback address, a link-local address or a cloud metadata service.
func captureLocal(host string) (loopback, never bool) {
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback(), ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || slices.Contains(lostMetadata, host) || slices.Contains(lostMetadata, "["+host+"]")
	}
	return host == "localhost" || strings.HasSuffix(host, ".localhost"), slices.Contains(lostMetadata, host)
}

func (c Config) validateCapture() error {
	p := c.Capture
	if p == nil {
		return nil
	}
	if n := len(p.Feeds); n == 0 || n > MaxCaptureFeeds {
		return bad("capture: feeds needs 1 to %d feeds", MaxCaptureFeeds)
	}
	names, dests := map[string]bool{}, map[string]bool{}
	rtcp := 0
	for i, f := range p.Feeds {
		if !captureNameRe.MatchString(f.Name) {
			return bad("capture: feed %d: name must be 1 to 32 lower case letters, digits or '-', starting with a letter", i+1)
		}
		if names[f.Name] {
			return bad("capture: feed %q is listed twice", f.Name)
		}
		names[f.Name] = true
		if f.Type != CaptureTypeHEP {
			return bad("capture: feed %q: type must be %q", f.Name, CaptureTypeHEP)
		}
		key, err := f.validateAddress()
		if err != nil {
			return err
		}
		if dests[key] {
			return bad("capture: feed %q has the address of another feed (listed twice)", f.Name)
		}
		dests[key] = true
		if err := c.validateCaptureTransport(f); err != nil {
			return err
		}
		if err := f.validateContent(); err != nil {
			return err
		}
		if err := c.validateCaptureLink(f); err != nil {
			return err
		}
		if f.RTCP {
			rtcp++
		}
	}
	if rtcp > 1 {
		return bad("capture: rtcp can go to one feed only: the media relay has one receiver for its statistics")
	}
	if rtcp == 1 && !c.RTPEngine.Local() {
		return bad("capture: rtcp needs the media relay of this host: a relay on another host is configured where it runs")
	}
	return p.validateShared()
}

func (f CaptureFeed) validateAddress() (key string, err error) {
	host, port, ok := CaptureHostPort(f.Address)
	if !ok {
		return "", bad("capture: feed %q: address must be a host name or an address, with an optional port (an IPv6 address in brackets), and nothing else", f.Name)
	}
	loopback, never := captureLocal(host)
	if never || (loopback && !f.AllowLocal) {
		return "", bad("capture: feed %q: the address is this host, link-local or a cloud metadata service: a feed on this host needs allow_local, and the others are never accepted", f.Name)
	}
	return f.EffectiveTransport() + "://" + host + ":" + strconv.Itoa(port), nil
}

func (c Config) validateCaptureTransport(f CaptureFeed) error {
	switch f.EffectiveTransport() {
	case CaptureTLS:
		if f.InsecurePlaintext {
			return bad("capture: feed %q: insecure_plaintext is for tcp and udp; tls is not plaintext", f.Name)
		}
		if c.Listen.TLSPort == 0 {
			return bad("capture: feed %q: a tls feed needs the TLS listener of the SBC (listen.tls_port): the module that sends it is the one that serves TLS", f.Name)
		}
		return c.validateCaptureTLS(f)
	case CaptureTCP, CaptureUDP:
		if !f.InsecurePlaintext {
			return bad("capture: feed %q: %s sends the copy in the clear: it needs insecure_plaintext (tls is the default)", f.Name, f.EffectiveTransport())
		}
		if f.TLSContext != "" {
			return bad("capture: feed %q: tls_context is for tls", f.Name)
		}
		if f.IncludeBodies {
			return bad("capture: feed %q: include_bodies sends the location and the media of emergency calls: it needs tls", f.Name)
		}
		if f.EffectiveTransport() == CaptureTCP && c.Listen.TCPPort == 0 {
			return bad("capture: feed %q: a tcp feed is sent from a TCP listener of the SBC (listen.tcp_port)", f.Name)
		}
		if f.EffectiveTransport() == CaptureUDP && c.Listen.UDPPort == 0 {
			return bad("capture: feed %q: a udp feed is sent from a UDP listener of the SBC (listen.udp_port)", f.Name)
		}
		return nil
	}
	return bad("capture: feed %q: transport must be %q, %q or %q", f.Name, CaptureTLS, CaptureTCP, CaptureUDP)
}

func (c Config) validateCaptureTLS(f CaptureFeed) error {
	if f.TLSContext == "" {
		return bad("capture: feed %q: a tls feed needs a tls_context, whose ca_file verifies the receiver", f.Name)
	}
	i := slices.IndexFunc(c.TLSContexts, func(t TLSContext) bool { return t.Name == f.TLSContext })
	if i < 0 {
		return bad("capture: feed %q: tls_context does not name a defined tls context", f.Name)
	}
	if c.TLSContexts[i].CAFile == "" {
		return bad("capture: feed %q: tls context %q has no ca_file; the receiver must be verified against one", f.Name, f.TLSContext)
	}
	return nil
}

func (f CaptureFeed) validateContent() error {
	switch {
	case !f.SIP && !f.RTCP:
		return bad("capture: feed %q carries nothing: set sip or rtcp", f.Name)
	case f.HEPVersion != 0 && f.HEPVersion != 2 && f.HEPVersion != 3:
		return bad("capture: feed %q: hep_version must be 2 or 3", f.Name)
	case f.HEPVersion == 2 && f.RTCP:
		return bad("capture: feed %q: rtcp is sent as HEP 3: hep_version 2 is for sip only", f.Name)
	case f.RTCP && !captureIPLiteral(f.Address):
		return bad("capture: feed %q: a feed that carries rtcp needs an IP address, not a name: the media relay does not start when it cannot resolve its receiver, and every call would lose its media", f.Name)
	case f.RTCP && f.EffectiveTransport() == CaptureTLS:
		return bad("capture: feed %q: the media relay sends rtcp over udp or tcp, never tls: send rtcp on a udp or tcp feed", f.Name)
	case f.RTCP && f.AuthKeyFile != "":
		return bad("capture: feed %q: the media relay cannot send an auth_key_file, so a feed with one carries no rtcp", f.Name)
	case f.AuthKeyFile != "" && f.EffectiveTransport() != CaptureTLS:
		return bad("capture: feed %q: a password is sent over tls only (over udp or tcp it would travel in the clear)", f.Name)
	case f.CaptureID < 0 || f.CaptureID > MaxCaptureID:
		return bad("capture: feed %q: capture_id must be 1 to %d", f.Name, MaxCaptureID)
	case f.HEPVersion == 2 && f.CaptureID > 65535:
		return bad("capture: feed %q: capture_id is 16 bits in hep_version 2: 1 to 65535", f.Name)
	case f.MaxPPS != 0 && !inRange(f.MaxPPS, 1, MaxCapturePPS):
		return bad("capture: feed %q: max_pps must be 1 to %d", f.Name, MaxCapturePPS)
	case f.AuthKeyFile != "" && (!captureKeyRe.MatchString(f.AuthKeyFile) || strings.Contains(f.AuthKeyFile, "..")):
		return bad("capture: feed %q: auth_key_file must be a .secret file directly in %s (a path, never the key)", f.Name, CaptureKeyDir)
	}
	return nil
}

func (c Config) validateCaptureLink(f CaptureFeed) error {
	if len(c.Interfaces) == 0 {
		if f.Interface != "" {
			return bad("capture: feed %q: interface names a link, and the configuration has none (an interfaces section)", f.Name)
		}
		return nil
	}
	i := slices.IndexFunc(c.Interfaces, func(l Interface) bool { return l.Name == f.Interface })
	if f.Interface == "" || i < 0 {
		return bad("capture: feed %q: interface must name a link of the interfaces section: the firewall lets the copy leave by that link only", f.Name)
	}
	if r := c.Interfaces[i].Role; r != RoleManagement && r != RoleService {
		return bad("capture: feed %q: interface must be a link of the management or the service role", f.Name)
	}
	return nil
}

// validateShared checks what the signalling service takes once for all its feeds (the agent id, the HEP version and the password are settings of the module
// that sends them), so the feeds that carry SIP must agree.
func (p *Capture) validateShared() error {
	var first *CaptureFeed
	sip := 0
	for i := range p.Feeds {
		if p.Feeds[i].SIP {
			sip++
		}
	}
	for i := range p.Feeds {
		f := &p.Feeds[i]
		if !f.SIP {
			continue
		}
		if f.Version() == 2 && sip > 1 {
			return bad("capture: feed %q: hep_version 2 sends to one receiver only (the module takes its address as a setting of its own): no other feed can carry sip", f.Name)
		}
		if first == nil {
			first = f
			continue
		}
		switch {
		case f.CaptureID != first.CaptureID:
			return bad("capture: feeds %q and %q carry sip with different capture_id: the signalling service has one agent id for all its feeds", first.Name, f.Name)
		case f.AuthKeyFile != first.AuthKeyFile:
			return bad("capture: feeds %q and %q carry sip with different auth_key_file: the signalling service has one password for all its feeds", first.Name, f.Name)
		case f.Version() != first.Version():
			return bad("capture: feeds %q and %q carry sip with different hep_version: the signalling service sends one version", first.Name, f.Name)
		}
	}
	return nil
}

// captureIPLiteral says whether the host of an address is an IP address (the media relay resolves a name when it starts, and does not start when it fails).
func captureIPLiteral(addr string) bool {
	host, _, ok := CaptureHostPort(addr)
	if !ok {
		return false
	}
	return net.ParseIP(strings.Trim(host, "[]")) != nil
}
