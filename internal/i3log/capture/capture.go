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

	callPrefix     = "urn:emergency:uid:callid:"
	incidentPrefix = "urn:emergency:uid:incidentid:"
)

var (
	// the form of the identifiers (NENA-STA-010), as internal/i3log checks them
	urn     = regexp.MustCompile(`^urn:emergency:uid:(callid|incidentid):[A-Za-z0-9]{10,32}:[A-Za-z0-9.-]+$`)
	visible = regexp.MustCompile(`^[!-~]{1,512}$`)
)

// Message is one SIP message of an emergency call, as the signalling service copied it.
type Message struct {
	CallID, IncidentID string // the NENA identifiers (URNs)
	Direction          i3log.Direction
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
	f := strings.Split(mark, "|")
	if len(f) != 3 || !strings.HasPrefix(f[1], callPrefix) || !strings.HasPrefix(f[2], incidentPrefix) || !urn.MatchString(f[1]) || !urn.MatchString(f[2]) {
		return Message{}, ErrMalformed
	}
	m.CallID, m.IncidentID = f[1], f[2]
	// the other element is where an incoming message came from and where an outgoing one goes
	ip4, ip6, port := chunkSourceIP4, chunkSourceIP6, chunkSourcePort
	switch f[0] {
	case "in":
		m.Direction = i3log.Incoming
	case "out":
		m.Direction, ip4, ip6, port = i3log.Outgoing, chunkDestIP4, chunkDestIP6, chunkDestPort
	default:
		return Message{}, ErrMalformed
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
	sip := string(c[chunkPayload])
	if m.SIPCallID = callIDOf(sip); m.SIPCallID == "" {
		return Message{}, ErrMalformed
	}
	m.SIP = strings.ReplaceAll(strings.ToValidUTF8(sip, "\uFFFD"), "\x00", "\uFFFD")
	return m, nil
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

// callIDOf is the value of the first Call-ID header (or its compact form), never anything of the body. A value that is not visible ASCII is none.
func callIDOf(sip string) string {
	_, rest, ok := strings.Cut(sip, "\r\n") // the start line
	for ok {
		var line string
		line, rest, ok = strings.Cut(rest, "\r\n")
		if line == "" {
			break
		}
		name, value, colon := strings.Cut(line, ":")
		name = strings.TrimRight(name, " \t")
		if colon && (strings.EqualFold(name, "Call-ID") || strings.EqualFold(name, "i")) {
			if v := strings.Trim(value, " \t"); visible.MatchString(v) {
				return v
			}
			return ""
		}
	}
	return ""
}

// Event builds the LogEvent of the message.
func (m Message) Event(elementID, agencyID string) (*i3log.Event, error) {
	body, err := i3log.NewBody(m.SIP)
	if err != nil {
		return nil, err
	}
	return i3log.NewCallSignalingMessage(i3log.Common{Time: m.Time, ElementID: elementID, AgencyID: agencyID,
		CallID: m.CallID, IncidentID: m.IncidentID, CallIDSIP: m.SIPCallID, IPAddressPort: m.Peer}, m.Direction, body)
}
