// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"
)

// I3Logging sends NENA i3 LogEvents (NENA-STA-010, section 4.12) to the agency's Logging Services (the paid features "nena" and "lost"; docs/I3-LOGGING.md).
// The section being present turns it on. Nothing acts on it yet: a configuration that has it is refused when it is stored or rendered.
type I3Logging struct {
	// ElementID is the FQDN of this element, in every event and in the emergency call and incident identifiers it makes.
	ElementID string `json:"element_id"`
	// AgencyID names the agency the events are for.
	AgencyID string `json:"agency_id"`
	// Servers are the Logging Services, tried in the order written: https, or http with InsecureHTTP. NENA wants a client to support two.
	Servers []I3LogServer `json:"servers"`
	// TLSContext names the TLS context that verifies the https servers (its ca_file) and presents this element's certificate to them (mutual TLS).
	TLSContext string `json:"tls_context,omitempty"`
	// InsecureHTTP allows http servers: the events, which carry call data, then travel in the clear.
	InsecureHTTP bool `json:"insecure_http,omitempty"`
	// SingleServerOK acknowledges that only one Logging Service is configured, where NENA expects two.
	SingleServerOK bool `json:"single_server_ok,omitempty"`
	// Signing is how an event is signed (JWS, EdDSA).
	Signing I3Signing `json:"signing"`
	// SpoolMaxMB caps the disk the events waiting for a server may take; MaxAgeHours how long one is kept.
	SpoolMaxMB  int `json:"spool_max_mb,omitempty"`
	MaxAgeHours int `json:"max_age_hours,omitempty"`
}

// I3LogServer is one Logging Service.
type I3LogServer struct {
	URL string `json:"url"`
	// Name is what alarms and the status call it; optional.
	Name string `json:"name,omitempty"`
}

// I3Signing: Mode is "prefer" (the default: sign when a key is configured), "require" (a key is needed and an unsigned event is never sent) or "none".
// Key and Cert are files (the same places and extensions as a TLS context's) and go together.
type I3Signing struct {
	Mode string `json:"mode,omitempty"`
	Key  string `json:"key,omitempty"`
	Cert string `json:"cert,omitempty"`
}

// i3 logging modes, defaults and bounds.
const (
	I3SignPrefer  = "prefer"
	I3SignRequire = "require"
	I3SignNone    = "none"

	MaxI3LogServers     = 4
	MaxI3LogName        = 64
	MaxI3AgencyID       = 64
	MinI3SpoolMB        = 64
	DefaultI3SpoolMB    = 2048
	MaxI3SpoolMB        = 65536
	MinI3AgeHours       = 1
	DefaultI3AgeHours   = 168
	MaxI3AgeHours       = 720
	maxI3ElementIDChars = 253
)

// SpoolMB is the cap on the spool, applying the default.
func (l I3Logging) SpoolMB() int { return orDefault(l.SpoolMaxMB, DefaultI3SpoolMB) }

// MaxAge is how long an event is kept, applying the default.
func (l I3Logging) MaxAge() time.Duration {
	return time.Duration(orDefault(l.MaxAgeHours, DefaultI3AgeHours)) * time.Hour
}

// EffectiveMode is the signing mode, applying the default.
func (s I3Signing) EffectiveMode() string {
	if s.Mode == "" {
		return I3SignPrefer
	}
	return s.Mode
}

var (
	i3AgencyRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?$`)
	i3NameRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// lostDereferences says whether a lost section asks for location by reference to be fetched. Nothing configures that yet, so it is false; the
// dereference is logged as LogEvents, so a lost section that has it needs i3_logging (docs/I3-LOGGING.md).
var lostDereferences = func(*LoST) bool { return false }

// i3ElementOK accepts a host name of at least two labels: it goes into URNs and a log event, so an address, a port or any other character is refused.
func i3ElementOK(s string) bool {
	return len(s) <= maxI3ElementIDChars && strings.Contains(s, ".") && net.ParseIP(s) == nil && validHost(s, false)
}

// validateI3Logging checks the section. Call it after the emergency class, the TLS contexts and LoST routing have been checked. A refused value is not
// repeated in the message: it may hold a password.
func (c Config) validateI3Logging() error {
	l := c.I3Logging
	if c.LoST != nil && l == nil && lostDereferences(c.LoST) {
		return bad("lost: fetching a location by reference needs i3_logging: the dereference is logged to a Logging Service")
	}
	if l == nil {
		return nil
	}
	if c.Emergency == nil {
		return bad("i3_logging: i3 logging needs the emergency class (an emergency section)")
	}
	if !i3ElementOK(l.ElementID) {
		return bad("i3_logging: element_id must be a host name of at least two labels (the FQDN of this element), at most %d characters, not an address", maxI3ElementIDChars)
	}
	if !i3AgencyRe.MatchString(l.AgencyID) {
		return bad("i3_logging: agency_id must be 1 to %d letters, digits, '.', '-' or '_', starting and ending with a letter or digit", MaxI3AgencyID)
	}
	if err := c.validateI3Capture(); err != nil {
		return err
	}
	https, err := l.validateServers()
	if err != nil {
		return err
	}
	if err := c.validateI3LoggingTLS(https); err != nil {
		return err
	}
	switch {
	case l.SpoolMaxMB != 0 && !inRange(l.SpoolMaxMB, MinI3SpoolMB, MaxI3SpoolMB):
		return bad("i3_logging: spool_max_mb must be %d to %d", MinI3SpoolMB, MaxI3SpoolMB)
	case l.MaxAgeHours != 0 && !inRange(l.MaxAgeHours, MinI3AgeHours, MaxI3AgeHours):
		return bad("i3_logging: max_age_hours must be %d to %d", MinI3AgeHours, MaxI3AgeHours)
	}
	return l.Signing.validate()
}

func (l *I3Logging) validateServers() (https bool, err error) {
	if n := len(l.Servers); n == 0 || n > MaxI3LogServers {
		return false, bad("i3_logging: servers needs 1 to %d Logging Services", MaxI3LogServers)
	}
	if len(l.Servers) == 1 && !l.SingleServerOK {
		return false, bad("i3_logging: NENA expects two Logging Services: add a second, or set single_server_ok to accept one")
	}
	seen, names := map[string]bool{}, map[string]bool{}
	for i, s := range l.Servers {
		scheme, key, ok := lostServer(s.URL)
		if !ok {
			return false, bad("i3_logging: server %d must be an https address of at most %d characters: a host (not this one, not link-local), an optional port and a plain path, "+
				"with no credentials, query or fragment", i+1, MaxLoSTServerURL)
		}
		if scheme == "http" && !l.InsecureHTTP {
			return false, bad("i3_logging: server %d uses http, which sends call data in the clear: it needs insecure_http", i+1)
		}
		if seen[key] {
			return false, bad("i3_logging: server %d is listed twice", i+1)
		}
		seen[key], https = true, https || scheme == "https"
		if s.Name != "" && !i3NameRe.MatchString(s.Name) {
			return false, bad("i3_logging: server %d: name must be 1 to %d letters, digits, '.', '-' or '_'", i+1, MaxI3LogName)
		}
		name := strings.ToLower(I3ServerName(i, s.Name))
		if names[name] {
			return false, bad("i3_logging: server %d: the name is used by another server (one without a name is server1, server2, ... by its place)", i+1)
		}
		names[name] = true
	}
	return https, nil
}

func (c Config) validateI3LoggingTLS(https bool) error {
	name := c.I3Logging.TLSContext
	if !https {
		if name != "" {
			return bad("i3_logging: tls_context is set but no server is https")
		}
		return nil
	}
	if name == "" {
		return bad("i3_logging: an https server needs a tls_context, whose ca_file verifies it")
	}
	i := slices.IndexFunc(c.TLSContexts, func(t TLSContext) bool { return t.Name == name })
	if i < 0 {
		return bad("i3_logging: tls_context does not name a defined tls context")
	}
	t := c.TLSContexts[i]
	if t.CAFile == "" {
		return bad("i3_logging: tls context %q has no ca_file; the Logging Services must be verified against one", name)
	}
	if !t.HasIdentity() {
		return bad("i3_logging: tls context %q has no certificate_file and private_key_file; NENA requires mutual TLS with the Logging Services", name)
	}
	return nil
}

func (s I3Signing) validate() error {
	switch s.Mode {
	case "", I3SignPrefer, I3SignRequire, I3SignNone:
	default:
		return bad("i3_logging: signing mode must be %q, %q or %q", I3SignPrefer, I3SignRequire, I3SignNone)
	}
	for _, f := range []struct{ what, path string }{{"key", s.Key}, {"cert", s.Cert}} {
		if f.path == "" {
			continue
		}
		if !tlsFileRe.MatchString(f.path) || strings.Contains(f.path, "..") {
			return bad("i3_logging: signing %s must be a file directly in /etc/osbc/tls with the extension .pem, .crt or .key (a path, never key material)", f.what)
		}
		if strings.HasSuffix(f.path, ".key") != (f.what == "key") {
			return bad("i3_logging: signing: the key file uses the .key extension, the cert file never does")
		}
	}
	switch {
	case s.EffectiveMode() == I3SignNone && (s.Key != "" || s.Cert != ""):
		return bad("i3_logging: signing mode %q takes no key or cert", I3SignNone)
	case (s.Key == "") != (s.Cert == ""):
		return bad("i3_logging: signing key and cert go together")
	case s.EffectiveMode() == I3SignRequire && s.Key == "":
		return bad("i3_logging: signing mode %q needs a key and a cert", I3SignRequire)
	case s.Key != "" && s.Key == s.Cert:
		return bad("i3_logging: signing key and cert must be different files")
	}
	return nil
}

// I3Port is the loopback port of the logging service (osbc-i3log.socket), where the signalling service sends the copies of emergency calls.
const I3Port = 8097

// validateI3Capture checks what a capture feed beside i3 logging may be. The signalling service has one HEP version for all it sends, and the logging
// service reads 3. A feed files its copies under the caller's Call-ID, so one that reached the logging service's port would let a caller write the mark of
// any emergency call: no feed may use that port, whatever the address (a name can resolve to this host).
func (c Config) validateI3Capture() error {
	if c.Capture == nil {
		return nil
	}
	for _, f := range c.Capture.Feeds {
		if _, port, ok := CaptureHostPort(f.Address); ok && port == I3Port {
			return bad("i3_logging: capture feed %q uses port %d, which is the logging service's", f.Name, I3Port)
		}
		if f.SIP && f.Version() != 3 {
			return bad("i3_logging: capture feed %q has hep_version 2: the logging service needs version 3, and the signalling service sends one version", f.Name)
		}
	}
	return nil
}

// ValidI3ServerName says whether a configuration can give a Logging Service this name.
func ValidI3ServerName(s string) bool { return i3NameRe.MatchString(s) }

// I3ServerName is what the alarms and metrics call server i (from 0): its configured name, or its place.
func I3ServerName(i int, configured string) string {
	if configured != "" {
		return configured
	}
	return fmt.Sprintf("server%d", i+1)
}
