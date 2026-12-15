// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// DefaultPort is the port of an MSRP URI that names none (RFC 4975 section 6.1).
const DefaultPort = 2855

// MaxPath is the most URIs a path holds: the relay refuses a longer one.
const MaxPath = 8

// URI is an MSRP URI: msrp or msrps, a host and a port, a session identifier and the transport tcp (the only one the RFC defines). A URI with
// user information is refused: nothing in 911 text or RCS uses it, and it is one more place for an address or a name to hide.
type URI struct {
	Secure  bool
	Host    string // a name, an IPv4 address or an IPv6 address without the brackets
	Port    int
	Session string
}

func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == ""
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '.' {
			return false
		}
	}
	return h[0] != '.' && h[0] != '-'
}

// ParseURI reads one MSRP URI.
func ParseURI(s string) (URI, error) {
	var u URI
	bad := func(why string) (URI, error) { return URI{}, fmt.Errorf("%w: URI, %s", ErrMalformed, why) }
	switch {
	case strings.HasPrefix(s, "msrp://"):
		s = s[len("msrp://"):]
	case strings.HasPrefix(s, "msrps://"):
		u.Secure = true
		s = s[len("msrps://"):]
	default:
		return bad("scheme")
	}
	if len(s) > 512 {
		return bad("length")
	}
	auth, rest, ok := strings.Cut(s, "/")
	if !ok {
		return bad("no session")
	}
	sid, tr, ok := strings.Cut(rest, ";")
	if !ok || tr != "tcp" {
		return bad("transport")
	}
	if !validTID(sid) {
		return bad("session")
	}
	u.Session = sid
	host, port := auth, ""
	if strings.HasPrefix(auth, "[") {
		end := strings.Index(auth, "]")
		if end < 0 {
			return bad("address")
		}
		host = auth[1:end]
		if a, err := netip.ParseAddr(host); err != nil || !a.Is6() {
			return bad("address")
		}
		switch tail := auth[end+1:]; {
		case tail == "":
		case strings.HasPrefix(tail, ":"):
			port = tail[1:]
		default:
			return bad("address")
		}
	} else if i := strings.LastIndex(auth, ":"); i >= 0 {
		host, port = auth[:i], auth[i+1:]
	}
	if !validHost(host) || (!strings.HasPrefix(auth, "[") && strings.Contains(host, ":")) {
		return bad("host")
	}
	u.Host = host
	u.Port = DefaultPort
	if port != "" || strings.HasSuffix(auth, ":") {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return bad("port")
		}
		u.Port = n
	}
	return u, nil
}

// String writes the URI with its port.
func (u URI) String() string {
	scheme := "msrp"
	if u.Secure {
		scheme = "msrps"
	}
	return scheme + "://" + net.JoinHostPort(u.Host, strconv.Itoa(u.Port)) + "/" + u.Session + ";tcp"
}

// ParsePath reads a To-Path or From-Path value: URIs separated by one space each, at most MaxPath.
func ParsePath(s string) ([]URI, error) {
	if s == "" {
		return nil, fmt.Errorf("%w: empty path", ErrMalformed)
	}
	parts := strings.Split(s, " ")
	if len(parts) > MaxPath {
		return nil, fmt.Errorf("%w: a path of more than %d URIs", ErrTooLarge, MaxPath)
	}
	out := make([]URI, 0, len(parts))
	for _, p := range parts {
		u, err := ParseURI(p)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, nil
}

// FormatPath is the inverse of ParsePath.
func FormatPath(p []URI) string {
	parts := make([]string, len(p))
	for i, u := range p {
		parts[i] = u.String()
	}
	return strings.Join(parts, " ")
}
