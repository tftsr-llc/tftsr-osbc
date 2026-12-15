// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"net/netip"
	"regexp"
	"slices"
)

// MSRP is the relay of text-to-911 and RCS sessions (RFC 4975; docs/MSRP.md). The section being present turns it on; a trunk takes MSRP sessions when it
// has msrp set. Every field is optional.
type MSRP struct {
	// Control is the loopback address the signalling service reaches the relay on. Default 127.0.0.1:8097.
	Control string `json:"control,omitempty"`
	// Port is the port the relay listens on at each service address of the SBC. Default 2855, the registered MSRP port.
	Port int `json:"port,omitempty"`
	// MaxSessions is how many sessions are open at once.
	MaxSessions int `json:"max_sessions,omitempty"`
	// MaxMessageBytes is the most bytes of one message (sent as chunks).
	MaxMessageBytes int `json:"max_message_bytes,omitempty"`
	// ContentTypes are the media types that cross, without parameters, in lower case. Default: text/plain, application/im-iscomposing+xml, message/imdn+xml.
	ContentTypes []string `json:"content_types,omitempty"`
}

// MSRP defaults and bounds.
const (
	DefaultMSRPControl      = "127.0.0.1:8097"
	DefaultMSRPPort         = 2855
	DefaultMSRPSessions     = 2048
	MaxMSRPSessions         = 100000
	DefaultMSRPMessageBytes = 65536
	MaxMSRPMessageBytes     = 64 << 20
	MaxMSRPContentTypes     = 16
)

// DefaultMSRPTypes are the content types that cross unless the section lists others. message/cpim is not among them: its inner headers carry addresses.
var DefaultMSRPTypes = []string{"text/plain", "application/im-iscomposing+xml", "message/imdn+xml"}

// ControlAddr is the control address, applying the default.
func (m MSRP) ControlAddr() string {
	if m.Control == "" {
		return DefaultMSRPControl
	}
	return m.Control
}

// RelayPort is the relay's port, applying the default.
func (m MSRP) RelayPort() int { return orDefault(m.Port, DefaultMSRPPort) }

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

var mediaType = regexp.MustCompile(`^[a-z][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$`)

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
		return nil
	}
	if c.Emergency == nil {
		return bad("msrp: the MSRP relay needs the emergency class (an emergency section)")
	}
	ap, err := netip.ParseAddrPort(m.ControlAddr())
	if err != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return bad("msrp: control must be a loopback address and port, for example %s", DefaultMSRPControl)
	}
	if m.Port != 0 && (m.Port < 1024 || m.Port > 65535) {
		return bad("msrp: port must be 1024 to 65535")
	}
	if m.Port < 0 || m.RelayPort() == int(ap.Port()) || m.RelayPort() == 5060 || m.RelayPort() == 5061 {
		return bad("msrp: port must not be the control port or a SIP port")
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
	seen := map[string]bool{}
	for _, t := range m.ContentTypes {
		if !mediaType.MatchString(t) || seen[t] || t[len(t)-2:] == "/*" {
			return bad("msrp: content_types must be distinct media types in lower case, without parameters or wildcards")
		}
		seen[t] = true
	}
	return nil
}
