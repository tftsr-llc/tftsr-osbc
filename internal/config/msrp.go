// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"cmp"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// MSRP is the relay of text-to-911 and RCS sessions (RFC 4975; docs/MSRP.md). The section being present turns it on; a trunk takes MSRP sessions when it
// has msrp set. Every field is optional.
type MSRP struct {
	// Port is the port the relay listens on at each service address of the SBC. Default 2855, the registered MSRP port.
	Port int `json:"port,omitempty"`
	// MaxSessions is how many sessions are open at once.
	MaxSessions int `json:"max_sessions,omitempty"`
	// MaxMessageBytes is the most bytes of one message (sent as chunks).
	MaxMessageBytes int `json:"max_message_bytes,omitempty"`
	// ContentTypes are the media types that cross, without parameters, in lower case. Default: text/plain, application/im-iscomposing+xml, message/imdn+xml.
	ContentTypes []string `json:"content_types,omitempty"`
	// Files, when set, lets files cross (RCS): media types of their own with a size of their own. Without it only the content types cross.
	Files *MSRPFiles `json:"files,omitempty"`
	// TLSContext turns MSRPS on (TLS on both legs of a session): it names the context whose certificate the relay presents, and whose ca_file is the authority
	// the callers' certificates must chain to. It is the relay's own, not one the SIP listener or a trunk uses. Without it the relay carries plain MSRP only.
	TLSContext string `json:"tls_context,omitempty"`
	// TLSPort is the port of the secure listener at each service address. Default 2856.
	TLSPort int `json:"tls_port,omitempty"`
}

// MSRPFiles are the files the relay carries. Both fields are required.
type MSRPFiles struct {
	// ContentTypes are the media types of the files, without parameters, in lower case.
	ContentTypes []string `json:"content_types"`
	// MaxBytes is the most bytes of one file.
	MaxBytes int `json:"max_bytes"`
	// BytesPerSecond paces the files of one side of a session (default 1 MiB), TotalBytesPerSecond those of all sessions (default 8 MiB).
	BytesPerSecond      int `json:"bytes_per_second,omitempty"`
	TotalBytesPerSecond int `json:"total_bytes_per_second,omitempty"`
}

// The bounds and defaults of the paces of files (the defaults are the relay's).
const (
	minMSRPFileRate          = 64 << 10
	maxMSRPFileRate          = 1 << 30
	defaultMSRPFileRate      = 1 << 20
	defaultMSRPFileRateTotal = 8 << 20
)

// MSRP defaults and bounds.
const (
	DefaultMSRPPort         = 2855
	DefaultMSRPSPort        = 2856
	DefaultMSRPSessions     = 2048
	MaxMSRPSessions         = 100000
	DefaultMSRPMessageBytes = 65536
	MaxMSRPMessageBytes     = 64 << 20
	MaxMSRPContentTypes     = 16
	// MaxMSRPTrunkAddresses is the most addresses a trunk for MSRP may have (its sources and its alternates): the signalling service hands them to the relay.
	MaxMSRPTrunkAddresses = 16
	// MaxMSRPTypesBytes bounds the content types together: they are written into every description and the signalling service keeps 4096 bytes of a reply.
	MaxMSRPTypesBytes = 1024
)

// DefaultMSRPTypes are the content types that cross unless the section lists others. message/cpim is not among them: its inner headers carry addresses.
var DefaultMSRPTypes = []string{"text/plain", "application/im-iscomposing+xml", "message/imdn+xml"}

// MSRPControl is the loopback address the signalling service reaches the relay on. It is fixed: the sidecar's socket unit and its firewall rule name it.
const MSRPControl = "127.0.0.1:8097"

// ControlAddr is the control address.
func (MSRP) ControlAddr() string { return MSRPControl }

// RelayPort is the relay's port, applying the default.
func (m MSRP) RelayPort() int { return orDefault(m.Port, DefaultMSRPPort) }

// Secure says whether the relay carries MSRPS.
func (m MSRP) Secure() bool { return m.TLSContext != "" }

// SecurePort is the port of the secure listener, applying the default.
func (m MSRP) SecurePort() int { return orDefault(m.TLSPort, DefaultMSRPSPort) }

// SessionLimit is the most sessions, applying the default.
func (m MSRP) SessionLimit() int { return orDefault(m.MaxSessions, DefaultMSRPSessions) }

// MessageLimit is the most bytes of a message, applying the default.
func (m MSRP) MessageLimit() int { return orDefault(m.MaxMessageBytes, DefaultMSRPMessageBytes) }

// Types is the content types that cross, applying the default. The result is a copy.
func (m MSRP) Types() []string {
	if len(m.ContentTypes) == 0 {
		return slices.Clone(DefaultMSRPTypes)
	}
	return slices.Clone(m.ContentTypes)
}

// mediaType is a type and a subtype of lower-case letters, digits and . + - only: the characters RFC 6838 allows beyond them ($ among them, which the signalling
// script treats as a variable) are not accepted, so a type can be written into any file as it is.
var mediaType = regexp.MustCompile(`^[a-z][a-z0-9.+-]{0,63}/[a-z0-9][a-z0-9.+-]{0,63}$`)

// validateMSRP checks the section and the trunk fields that belong to it. Call it after the trunks and the emergency class have been checked.
func (c Config) validateMSRP() error {
	m := c.MSRP
	used := false
	for _, t := range c.Trunks {
		used = used || t.MSRP
	}
	if m == nil {
		if used {
			return bad("a trunk has msrp set: that needs the relay (an msrp section)")
		}
		for _, t := range c.Trunks {
			if t.MSRPTLSContext != "" {
				return bad("trunk %q has msrp_tls_context: that needs the relay (an msrp section)", t.Name)
			}
		}
		return nil
	}
	for _, t := range c.Trunks {
		// the relay lets only the addresses of the trunk connect to its session
		if n := len(c.MSRPAddresses(t)); t.MSRP && (n == 0 || n > MaxMSRPTrunkAddresses) {
			return bad("trunk %q has msrp set: it needs 1 to %d addresses (a host that is an address, sources, or proxy set elements that are one address), it has %d", t.Name, MaxMSRPTrunkAddresses, n)
		}
	}
	if c.Emergency == nil {
		return bad("msrp: the MSRP relay needs the emergency class (an emergency section)")
	}
	ap := netip.MustParseAddrPort(MSRPControl)
	if c.Capture != nil {
		for _, f := range c.Capture.Feeds {
			if h, p, err := net.SplitHostPort(f.Address); err == nil && p == strconv.Itoa(int(ap.Port())) && (h == ap.Addr().String() || h == "localhost") {
				return bad("msrp: capture feed %q would send to the control port of the relay", f.Name)
			}
		}
	}
	if m.Port != 0 && (m.Port < 1024 || m.Port > 65535) {
		return bad("msrp: port must be 1024 to 65535")
	}
	if p := m.RelayPort(); p == int(ap.Port()) || p == 5060 || p == 5061 || p == c.Listen.TCPPort || p == c.Listen.TLSPort || p == c.Listen.UDPPort {
		return bad("msrp: port must not be the control port or a SIP port")
	}
	if p := m.RelayPort(); p >= EphemeralPortMin && p <= EphemeralPortMax {
		return bad("msrp: port %d is in the kernel's ephemeral port range %d-%d: an outgoing connection could take it before the relay binds it", p, EphemeralPortMin, EphemeralPortMax)
	}
	if m.MaxSessions < 0 || m.MaxSessions > MaxMSRPSessions {
		return bad("msrp: max_sessions must be 1 to %d", MaxMSRPSessions)
	}
	if m.MaxMessageBytes < 0 || m.MaxMessageBytes > MaxMSRPMessageBytes {
		return bad("msrp: max_message_bytes must be 1 to %d", MaxMSRPMessageBytes)
	}
	if len(m.ContentTypes) > MaxMSRPContentTypes {
		return bad("msrp: content_types has at most %d entries", MaxMSRPContentTypes)
	}
	total := 0
	for _, t := range m.ContentTypes {
		total += len(t) + 1
	}
	if total > MaxMSRPTypesBytes {
		return bad("msrp: content_types are %d bytes together, at most %d (the descriptions that carry them must stay small)", total, MaxMSRPTypesBytes)
	}
	seen := map[string]bool{}
	for _, t := range m.ContentTypes {
		if !mediaType.MatchString(t) || seen[t] || t[len(t)-2:] == "/*" {
			return bad("msrp: content_types must be distinct media types in lower case, without parameters or wildcards")
		}
		seen[t] = true
	}
	if err := c.validateMSRPFiles(); err != nil {
		return err
	}
	return c.validateMSRPS()
}

// validateMSRPFiles checks the files: types of their own that are not containers (nothing looks inside one, and the headers in it can hold addresses), and a
// size. With the content types they must fit a description.
func (c Config) validateMSRPFiles() error {
	f := c.MSRP.Files
	if f == nil {
		return nil
	}
	if len(f.ContentTypes) == 0 || f.MaxBytes < 1 || f.MaxBytes > MaxMSRPMessageBytes {
		return bad("msrp: files needs content_types and a max_bytes of 1 to %d", MaxMSRPMessageBytes)
	}
	for _, v := range []int{f.BytesPerSecond, f.TotalBytesPerSecond} {
		if v != 0 && (v < minMSRPFileRate || v > maxMSRPFileRate) {
			return bad("msrp: files: a pace is %d to %d bytes a second", minMSRPFileRate, maxMSRPFileRate)
		}
	}
	if cmp.Or(f.BytesPerSecond, defaultMSRPFileRate) > cmp.Or(f.TotalBytesPerSecond, defaultMSRPFileRateTotal) {
		return bad("msrp: files: bytes_per_second is not above total_bytes_per_second")
	}
	all := append(c.MSRP.Types(), f.ContentTypes...)
	total := 0
	for _, t := range all {
		total += len(t) + 1
	}
	if len(all) > MaxMSRPContentTypes || total > MaxMSRPTypesBytes {
		return bad("msrp: the content types and the file types together are at most %d, of %d bytes", MaxMSRPContentTypes, MaxMSRPTypesBytes)
	}
	seen := map[string]bool{}
	for _, t := range c.MSRP.Types() {
		seen[t] = true
	}
	for _, t := range f.ContentTypes {
		if !mediaType.MatchString(t) || seen[t] {
			return bad("msrp: files: content_types must be media types in lower case, without parameters or wildcards, and not among the content_types of the messages")
		}
		if major, _, _ := strings.Cut(t, "/"); major == "message" || major == "multipart" || t == "application/sdp" {
			return bad("msrp: files: %q holds headers or descriptions of its own that are not looked at", t)
		}
		seen[t] = true
	}
	return nil
}

// validateMSRPS checks MSRPS (TLS on both legs): the relay's context, the port and the trunks' contexts. The contexts are the relay's own and the trunks': a
// context the SIP side uses is not taken, because its authority is the SIP peers' and what it vouches for there must not be what vouches for a text session.
func (c Config) validateMSRPS() error {
	m := c.MSRP
	ctxs := map[string]TLSContext{}
	for _, tc := range c.TLSContexts {
		ctxs[tc.Name] = tc
	}
	sip := map[string]bool{c.Listen.TLSContext: c.Listen.TLSContext != ""}
	for _, t := range c.Trunks {
		if t.TLSContext != "" {
			sip[t.TLSContext] = true
		}
	}
	// what a context of MSRPS must be: not the SIP side's, with an authority, and with nothing the relay would ignore (it asks no
	// client policy of its own: it always asks for a certificate)
	check := func(what, name string) (TLSContext, error) {
		tc, ok := ctxs[name]
		switch {
		case !ok:
			return tc, bad("%s %q does not name a defined tls context", what, name)
		case sip[name]:
			return tc, bad("%s %q is a tls context of the SIP side: MSRPS has contexts of its own", what, name)
		case tc.CAFile == "":
			return tc, bad("%s %q has no ca_file: the peers' certificates need an authority to be checked against", what, name)
		case tc.ClientVerification() != "off":
			return tc, bad("%s %q sets verify_client: the relay always asks for a certificate, so it would be ignored", what, name)
		}
		// by file, not by name: the same files under another context name are the same key and the same authority
		for _, other := range c.TLSContexts {
			if other.Name == name {
				continue
			}
			if other.CAFile == tc.CAFile {
				return tc, bad("%s %q has the ca_file of the tls context %q: MSRPS has authorities of its own", what, name, other.Name)
			}
			if tc.PrivateKeyFile != "" && other.PrivateKeyFile == tc.PrivateKeyFile {
				return tc, bad("%s %q has the private_key_file of the tls context %q: the relay is given no key that anything else uses", what, name, other.Name)
			}
		}
		if l := c.I3Logging; l != nil && tc.PrivateKeyFile != "" && l.Signing.Key == tc.PrivateKeyFile {
			return tc, bad("%s %q has the key the logged events are signed with: the relay is given no key that anything else uses", what, name)
		}
		return tc, nil
	}
	if !m.Secure() {
		if m.TLSPort != 0 {
			return bad("msrp: tls_port needs a tls_context")
		}
		for _, t := range c.Trunks {
			if t.MSRPTLSContext != "" {
				return bad("trunk %q has msrp_tls_context but the msrp section has no tls_context", t.Name)
			}
		}
		return nil
	}
	relay, err := check("msrp tls_context", m.TLSContext)
	if err != nil {
		return err
	}
	if relay.OCSPURL != "" {
		return bad("msrp tls_context %q has ocsp_url, which the MSRP relay does not check (it reads the revocation lists only)", m.TLSContext)
	}
	if !relay.HasIdentity() {
		return bad("msrp tls_context %q has no certificate and key: the relay must present one", m.TLSContext)
	}
	if m.TLSPort != 0 && (m.TLSPort < 1024 || m.TLSPort > 65535) {
		return bad("msrp: tls_port must be 1024 to 65535")
	}
	sp := m.SecurePort()
	switch {
	case sp == m.RelayPort() || sp == 5060 || sp == 5061 || sp == c.Listen.TCPPort || sp == c.Listen.TLSPort || sp == c.Listen.UDPPort || sp == int(netip.MustParseAddrPort(MSRPControl).Port()):
		return bad("msrp: tls_port must not be the relay's plain port, the control port or a SIP port")
	case sp >= EphemeralPortMin && sp <= EphemeralPortMax:
		return bad("msrp: tls_port %d is in the kernel's ephemeral port range %d-%d: an outgoing connection could take it before the relay binds it", sp, EphemeralPortMin, EphemeralPortMax)
	}
	byContext := map[string]string{} // a trunk context -> the trunk that has it
	byCA := map[string]string{ca(relay): "the relay's own"}
	for _, t := range c.Trunks {
		if t.MSRPTLSContext == "" {
			continue
		}
		if !t.MSRP {
			return bad("trunk %q has msrp_tls_context but not msrp", t.Name)
		}
		if t.MSRPTLSContext == m.TLSContext {
			return bad("trunk %q: msrp_tls_context is the relay's own context, which vouches for the callers", t.Name)
		}
		tc, err := check("trunk "+strconv.Quote(t.Name)+" msrp_tls_context", t.MSRPTLSContext)
		if err != nil {
			return err
		}
		if tc.OCSPURL != "" {
			return bad("trunk %q: msrp_tls_context %q has ocsp_url, which the MSRP relay does not check (it reads the revocation lists only)", t.Name, t.MSRPTLSContext)
		}
		if tc.CertificateFile != "" || tc.PrivateKeyFile != "" || tc.MinVersion != "" {
			return bad("trunk %q: msrp_tls_context %q may have a ca_file only: the relay presents its own certificate and takes its min_version from its own context, so the rest would be ignored", t.Name, t.MSRPTLSContext)
		}
		if other, dup := byContext[t.MSRPTLSContext]; dup {
			return bad("trunks %q and %q have the same msrp_tls_context: each trunk is its own peer and has its own", other, t.Name)
		}
		byContext[t.MSRPTLSContext] = t.Name
		if other, dup := byCA[ca(tc)]; dup {
			return bad("trunk %q: msrp_tls_context %q has the ca_file of %s: each peer has an authority of its own", t.Name, t.MSRPTLSContext, other)
		}
		byCA[ca(tc)] = "trunk " + strconv.Quote(t.Name)
	}
	return nil
}

func ca(tc TLSContext) string { return tc.CAFile }
