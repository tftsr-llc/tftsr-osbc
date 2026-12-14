// SPDX-License-Identifier: AGPL-3.0-only

// Package capture turns the copy of a SIP message that the signalling service mirrors to the i3 logging service (HEP version 3 over loopback, docs/I3-LOGGING.md)
// into a CallSignalingMessage LogEvent.
package capture

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
)

var (
	// ErrMalformed is a packet that is not a HEP 3 copy of a SIP message with everything an event needs.
	ErrMalformed = errors.New("capture: malformed copy")
	// ErrNotOurs is a well formed packet that is not marked for i3 logging.
	ErrNotOurs = errors.New("capture: not marked for i3 logging")
)

// The chunk types of HEP 3 that are read.
const (
	chunkSourceIP4    uint16 = 3
	chunkDestIP4      uint16 = 4
	chunkSourceIP6    uint16 = 5
	chunkDestIP6      uint16 = 6
	chunkSourcePort   uint16 = 7
	chunkDestPort     uint16 = 8
	chunkSeconds      uint16 = 9
	chunkMicroseconds uint16 = 10
	chunkProtocol     uint16 = 11
	chunkPayload      uint16 = 15
	chunkCorrelation  uint16 = 17

	protocolSIP = 1
	maxCallID   = 512

	callPrefix     = "urn:emergency:uid:callid:"
	incidentPrefix = "urn:emergency:uid:incidentid:"
)

var (
	// the form of the identifiers (NENA-STA-010), as internal/i3log checks them
	urn = regexp.MustCompile(`^urn:emergency:uid:(callid|incidentid):[A-Za-z0-9]{10,32}:[A-Za-z0-9.-]+$`)
)

// causes are why a call is sent to a trunk, as the signalling service says it: by the location's answer, to the default trunk because there was none, to
// the next address after one failed, to the default trunk because the
// chosen one could not take it, or by the trunk's own route.
var causes = map[string]bool{"lost": true, "default": true, "failover": true, "overflow": true, "route": true}

// Message is one SIP message of an emergency call, as the signalling service copied it.
type Message struct {
	CallID, IncidentID string // the NENA identifiers (URNs)
	Direction          i3log.Direction
	Kind               string // "start", "end" or "route" for a mark of the call, "" for a message
	Cause              string // of a "route" mark: why the call was sent there
	Peer               string // the other element, IP:port
	Time               time.Time
	SIPCallID          string
	SIP                string
}

// Decode reads one datagram: exactly one HEP 3 packet. Errors name no content.
func Decode(packet []byte) (Message, error) {
	c, err := chunks(packet)
	if err != nil {
		return Message{}, err
	}
	mark, ok := strings.CutPrefix(string(c[chunkCorrelation]), "i3|")
	if !ok {
		return Message{}, ErrNotOurs
	}
	var m Message
	// the Call-ID comes last and may itself hold a bar; it is the one the signalling service parsed, so the headers here are never read
	f := strings.SplitN(mark, "|", 4)
	if len(f) != 4 || f[3] == "" || !strings.HasPrefix(f[1], callPrefix) || !strings.HasPrefix(f[2], incidentPrefix) || !urn.MatchString(f[1]) || !urn.MatchString(f[2]) {
		return Message{}, ErrMalformed
	}
	m.CallID, m.IncidentID, m.SIPCallID = f[1], f[2], CallIDText(f[3])
	// the other element is where an incoming message came from and where an outgoing one goes
	ip4, ip6, port := chunkSourceIP4, chunkSourceIP6, chunkSourcePort
	switch f[0] {
	case "in":
		m.Direction = i3log.Incoming
	case "start", "end":
		m.Direction, m.Kind = i3log.Incoming, f[0]
	case "out":
		m.Direction, ip4, ip6, port = i3log.Outgoing, chunkDestIP4, chunkDestIP6, chunkDestPort
	default:
		cause, ok := strings.CutPrefix(f[0], "route:")
		if !ok || !causes[cause] {
			return Message{}, ErrMalformed
		}
		m.Direction, m.Kind, m.Cause, ip4, ip6, port = i3log.Outgoing, "route", cause, chunkDestIP4, chunkDestIP6, chunkDestPort
	}
	addr := c[ip4]
	if len(addr) != net.IPv4len {
		addr = c[ip6]
		if len(addr) != net.IPv6len {
			return Message{}, ErrMalformed
		}
	}
	if len(c[port]) != 2 || len(c[chunkSeconds]) != 4 || len(c[chunkMicroseconds]) != 4 || len(c[chunkProtocol]) != 1 || c[chunkProtocol][0] != protocolSIP {
		return Message{}, ErrMalformed
	}
	a, _ := netip.AddrFromSlice(addr)
	m.Peer = netip.AddrPortFrom(a.Unmap(), binary.BigEndian.Uint16(c[port])).String()
	sec := binary.BigEndian.Uint32(c[chunkSeconds])
	usec := binary.BigEndian.Uint32(c[chunkMicroseconds])
	if sec == 0 || usec >= 1_000_000 {
		return Message{}, ErrMalformed
	}
	m.Time = time.Unix(int64(sec), int64(usec)*1000)
	if m.SIP = text(c[chunkPayload]); m.SIP == "" {
		return Message{}, ErrMalformed
	}
	return m, nil
}

// text is the message as an event can hold it: each byte that is not part of UTF-8 text, and NUL, becomes "?" (never longer than what arrived, so a message
// cannot be grown past what an event takes).
func text(b []byte) string {
	var out strings.Builder
	out.Grow(len(b))
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		if r == 0 || (r == utf8.RuneError && n == 1) {
			out.WriteByte('?')
		} else {
			out.Write(b[:n])
		}
		b = b[n:]
	}
	return out.String()
}

// CallIDText is the Call-ID as an event can hold it: visible ASCII, at most maxCallID bytes. A record with an altered Call-ID is better than none.
func CallIDText(s string) string {
	b := []byte(s[:min(len(s), maxCallID)])
	for i, c := range b {
		if c < '!' || c > '~' {
			b[i] = '?'
		}
	}
	return string(b)
}

// chunks reads the chunks of the packet by type (the vendor is not looked at: the sender is our own signalling service).
func chunks(b []byte) (map[uint16][]byte, error) {
	if len(b) < 6 || string(b[:4]) != "HEP3" || int(binary.BigEndian.Uint16(b[4:6])) != len(b) {
		return nil, ErrMalformed
	}
	out := map[uint16][]byte{}
	for b = b[6:]; len(b) > 0; {
		if len(b) < 6 {
			return nil, ErrMalformed
		}
		typ, l := binary.BigEndian.Uint16(b[2:4]), int(binary.BigEndian.Uint16(b[4:6]))
		if l < 6 || l > len(b) {
			return nil, ErrMalformed
		}
		out[typ], b = b[6:l], b[l:]
	}
	return out, nil
}

// Event builds the LogEvent of the message: CallStart or CallEnd for a mark of the call, else the message itself.
func (m Message) Event(elementID, agencyID string) (*i3log.Event, error) {
	common := i3log.Common{Time: m.Time, ElementID: elementID, AgencyID: agencyID, CallID: m.CallID, IncidentID: m.IncidentID, CallIDSIP: m.SIPCallID,
		IPAddressPort: m.Peer}
	switch m.Kind {
	case "start":
		return i3log.NewCallStart(common, m.Direction, "")
	case "end":
		return i3log.NewCallEnd(common, m.Direction, "")
	case "route":
		return i3log.NewRoute(common, m.SIP, m.Cause)
	}
	body, err := i3log.NewBody(m.SIP)
	if err != nil {
		return nil, err
	}
	return i3log.NewCallSignalingMessage(common, m.Direction, body)
}
