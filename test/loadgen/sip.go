// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

type header struct{ name, value string }

// message is one SIP datagram. A request has method and ruri, a response has status.
type message struct {
	method, ruri string
	status       int
	headers      []header
	body         []byte
}

var errNotSIP = errors.New("not a SIP message")

var compactNames = map[string]string{"v": "via", "f": "from", "t": "to", "i": "call-id", "m": "contact", "l": "content-length", "c": "content-type"}

// parseMessage reads a datagram. It accepts only messages that carry the headers every transaction needs.
func parseMessage(b []byte) (*message, error) {
	head, body, ok := strings.Cut(string(b), "\r\n\r\n")
	if !ok {
		return nil, errNotSIP
	}
	lines := strings.Split(head, "\r\n")
	m := &message{}
	if rest, ok := strings.CutPrefix(lines[0], "SIP/2.0 "); ok {
		code, _, _ := strings.Cut(rest, " ")
		n, err := strconv.Atoi(code)
		if err != nil || n < 100 || n > 699 {
			return nil, errNotSIP
		}
		m.status = n
	} else {
		f := strings.Split(lines[0], " ")
		if len(f) != 3 || f[0] == "" || f[2] != "SIP/2.0" {
			return nil, errNotSIP
		}
		m.method, m.ruri = f[0], f[1]
	}
	// a stray CR or LF would be written into our own messages when a value is echoed
	for _, l := range lines {
		if strings.ContainsAny(l, "\r\n\x00") {
			return nil, errNotSIP
		}
	}
	for _, l := range lines[1:] {
		if l != "" && (l[0] == ' ' || l[0] == '\t') && len(m.headers) > 0 {
			m.headers[len(m.headers)-1].value += " " + strings.TrimSpace(l)
			continue
		}
		name, value, ok := strings.Cut(l, ":")
		if !ok {
			return nil, errNotSIP
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if long, ok := compactNames[name]; ok {
			name = long
		}
		m.headers = append(m.headers, header{name, strings.TrimSpace(value)})
	}
	// a request without Via, From or To cannot be answered
	need := []string{"Call-ID", "CSeq"}
	if m.method != "" {
		need = append(need, "Via", "From", "To")
	}
	for _, n := range need {
		if m.get(n) == "" {
			return nil, fmt.Errorf("%w: no %s", errNotSIP, n)
		}
	}
	if _, meth := m.cseq(); meth == "" {
		return nil, fmt.Errorf("%w: bad CSeq", errNotSIP)
	}
	if v := m.get("Content-Length"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > len(body) {
			return nil, fmt.Errorf("%w: bad Content-Length", errNotSIP)
		}
		body = body[:n]
	}
	m.body = []byte(body)
	return m, nil
}

// all returns every header line of a name (long form, any case).
func (m *message) all(name string) []string {
	var out []string
	for _, h := range m.headers {
		if strings.EqualFold(h.name, name) {
			out = append(out, h.value)
		}
	}
	return out
}

func (m *message) get(name string) string {
	for _, h := range m.headers {
		if strings.EqualFold(h.name, name) {
			return h.value
		}
	}
	return ""
}

// list returns the comma separated values of every line of a header, commas inside <> or quotes kept.
func (m *message) list(name string) []string {
	var out []string
	for _, v := range m.all(name) {
		quoted, angle, start := false, false, 0
		for i := 0; i < len(v); i++ {
			switch c := v[i]; {
			case quoted && c == '\\':
				i++
			case c == '"':
				quoted = !quoted
			case !quoted && c == '<':
				angle = true
			case !quoted && c == '>':
				angle = false
			case !quoted && !angle && c == ',':
				out = append(out, strings.TrimSpace(v[start:i]))
				start = i + 1
			}
		}
		out = append(out, strings.TrimSpace(v[start:]))
	}
	return out
}

func (m *message) cseq() (int, string) {
	f := strings.Fields(m.get("CSeq"))
	if len(f) != 2 {
		return 0, ""
	}
	n, err := strconv.Atoi(f[0])
	if err != nil || n < 0 {
		return 0, ""
	}
	return n, f[1]
}

// params returns what follows the URI of a name-addr or addr-spec header value.
func params(v string) string {
	if i := strings.LastIndexByte(v, '>'); i >= 0 {
		return v[i+1:]
	}
	if i := strings.IndexByte(v, ';'); i >= 0 {
		return v[i:]
	}
	return ""
}

func param(list, name string) string {
	for _, p := range strings.Split(list, ";") {
		k, v, ok := strings.Cut(p, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func tagOf(v string) string { return param(params(v), "tag") }

func branchOf(via string) string { return param(via, "branch") }

func uriOf(v string) string {
	if i := strings.LastIndexByte(v, '<'); i >= 0 {
		u, _, ok := strings.Cut(v[i+1:], ">")
		if !ok {
			return ""
		}
		return u
	}
	u, _, _ := strings.Cut(v, ";")
	return strings.TrimSpace(u)
}

// buildSDP is a G.711 µ-law offer or answer with 20 ms packets; with keys it is SRTP (SDES).
func buildSDP(ap netip.AddrPort, keys ...sdpCrypto) []byte {
	profile, lines := "RTP/AVP", ""
	for _, k := range keys {
		profile = "RTP/SAVP"
		lines += k.line()
	}
	family := "IP4"
	if ap.Addr().Is6() {
		family = "IP6"
	}
	return fmt.Appendf(nil, "v=0\r\no=- 1 1 IN %[1]s %[2]s\r\ns=-\r\nc=IN %[1]s %[2]s\r\nt=0 0\r\nm=audio %[3]d %[4]s 0\r\na=rtpmap:0 PCMU/8000\r\na=ptime:20\r\n%[5]s",
		family, ap.Addr(), ap.Port(), profile, lines)
}

// mediaAddress returns where the first audio stream of an SDP is to be sent. Addresses nobody can mean (unspecified,
// multicast, broadcast) are refused.
func mediaAddress(sdp []byte) (netip.AddrPort, bool) {
	var session, media string
	port, inAudio, seenMedia := 0, false, false
	for _, l := range strings.Split(string(sdp), "\n") {
		l = strings.TrimRight(l, "\r")
		if rest, ok := strings.CutPrefix(l, "m="); ok {
			if inAudio {
				break
			}
			seenMedia = true
			f := strings.Fields(rest)
			if len(f) >= 2 && f[0] == "audio" {
				inAudio = true
				port, _ = strconv.Atoi(f[1])
			}
		} else if rest, ok := strings.CutPrefix(l, "c="); ok {
			f := strings.Fields(rest)
			if len(f) != 3 {
				continue
			}
			if !seenMedia {
				session = f[2]
			} else if inAudio {
				media = f[2]
			}
		}
	}
	if media == "" {
		media = session
	}
	a, err := netip.ParseAddr(media)
	if err != nil || port <= 0 || port > 65535 || a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(a, uint16(port)), true
}
