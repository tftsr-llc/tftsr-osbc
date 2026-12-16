// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// ErrUnsupportedSDP is returned for a well-formed SDP that has a shape the relay does not carry yet: more than one stream, another kind of stream, a file
// transfer or an attribute it does not know. The signalling service answers such an offer 488.
var ErrUnsupportedSDP = errors.New("msrp: an SDP the relay does not carry")

const (
	maxSDPBytes = 8 << 10
	maxSDPLine  = 1 << 10
	maxSDPTypes = 16
)

var (
	sdpMediaType = regexp.MustCompile(`^[a-z][a-z0-9.+-]{0,63}/[a-z0-9][a-z0-9.+-]{0,63}$`)
	sdpDigits    = regexp.MustCompile(`^[0-9]{1,20}$`)
)

// The attributes of a file transfer (RFC 5547) that cross, each in a strict form: they go into the other side's description as they are. file-icon is not among
// them (it names a part of the message, which is not passed on).
var sdpFileAttrs = map[string]*regexp.Regexp{
	"file-selector":    regexp.MustCompile(`^(name:"[^"]{1,255}"|type:[a-z0-9.+-]{1,64}/[a-z0-9.+-]{1,64}|size:[0-9]{1,15}|hash:[a-z0-9-]{1,16}:[0-9A-F]{2}(:[0-9A-F]{2}){0,63})( (name:"[^"]{1,255}"|type:[a-z0-9.+-]{1,64}/[a-z0-9.+-]{1,64}|size:[0-9]{1,15}|hash:[a-z0-9-]{1,16}:[0-9A-F]{2}(:[0-9A-F]{2}){0,63})){0,3}$`),
	"file-transfer-id": regexp.MustCompile(`^[A-Za-z0-9.+_-]{1,64}$`),
	"file-disposition": regexp.MustCompile(`^(render|attachment|session)$`),
	"file-date":        regexp.MustCompile(`^(creation|modification|read):"[A-Za-z0-9 ,:+-]{1,40}"( (creation|modification|read):"[A-Za-z0-9 ,:+-]{1,40}"){0,2}$`),
	"file-range":       regexp.MustCompile(`^[0-9]{1,15}-([0-9]{1,15}|\*)$`),
}

var (
	sdpFileType = regexp.MustCompile(`(^| )type:([^ ]+)`)
	sdpFileSize = regexp.MustCompile(`(^| )size:([0-9]+)`)
)

// fileOf is the media type and the size the file selector says, "" and 0 where it says none. The name is taken out first: it may hold anything.
func (d SDP) fileOf() (mt string, size int64) {
	for _, a := range d.File {
		if v, ok := strings.CutPrefix(a, "file-selector:"); ok {
			v = sdpFileName.ReplaceAllString(v, "")
			if m := sdpFileType.FindStringSubmatch(v); m != nil {
				mt = m[2]
			}
			if m := sdpFileSize.FindStringSubmatch(v); m != nil {
				size, _ = strconv.ParseInt(m[2], 10, 64)
			}
		}
	}
	return mt, size
}

var sdpFileName = regexp.MustCompile(`name:"[^"]*"`)

// SDP is the one MSRP stream of a session description, as far as the relay reads it. Everything else of the document is dropped: what the relay sends on is
// made of its own values (Render).
type SDP struct {
	SessID, SessVer string   // of the o= line, kept so that a later description of the same session is coherent
	Host            string   // the address of the c= line
	Port            int      // the port of the m= line
	Path            []URI    // the a=path line
	Setup           string   // active, passive or actpass
	Types           []string // a=accept-types, none when the line is absent
	Secure          bool     // TCP/TLS/MSRP with an msrps path (MSRPS); otherwise TCP/MSRP with an msrp path
	// Direction is sendonly or recvonly ("" for both ways), and File the attributes of a file transfer, "name:value" in their order.
	Direction string
	File      []string
}

func unsupported(why string) error  { return fmt.Errorf("%w: %s", ErrUnsupportedSDP, why) }
func malformedSDP(why string) error { return fmt.Errorf("%w: SDP, %s", ErrMalformed, why) }

// ParseSDP reads a session description with exactly one MSRP stream over TCP and refuses everything else, strictly: lines end in CR LF and hold printable ASCII,
// the document and each line are bounded, an attribute that is not known is refused rather than passed on.
func ParseSDP(doc string) (SDP, error) {
	var d SDP
	if len(doc) == 0 || len(doc) > maxSDPBytes {
		return d, malformedSDP("size")
	}
	if !strings.HasSuffix(doc, "\r\n") {
		return d, malformedSDP("the last line does not end in CR LF")
	}
	lines := strings.Split(doc[:len(doc)-2], "\r\n")
	var (
		haveO, haveM, haveSetup, havePath, haveTypes bool
		conn                                         string
		connSet                                      bool
		proto                                        bool
	)
	for i, l := range lines {
		if len(l) > maxSDPLine {
			return d, malformedSDP("a line is too long")
		}
		for j := 0; j < len(l); j++ {
			if l[j] < 0x20 || l[j] > 0x7e {
				return d, malformedSDP("a byte that is not printable ASCII")
			}
		}
		if len(l) < 2 || l[1] != '=' {
			return d, malformedSDP("a line that is not type=value")
		}
		if i == 0 && l != "v=0" {
			return d, malformedSDP("the first line is not v=0")
		}
		typ, val := l[0], l[2:]
		switch typ {
		case 'v':
			if i != 0 {
				return d, malformedSDP("a second version line")
			}
		case 'o':
			f := strings.Fields(val)
			if haveO || len(f) != 6 || f[3] != "IN" || (f[4] != "IP4" && f[4] != "IP6") || !sdpDigits.MatchString(f[1]) || !sdpDigits.MatchString(f[2]) {
				return d, malformedSDP("the origin line")
			}
			haveO, d.SessID, d.SessVer = true, f[1], f[2]
		case 'c':
			f := strings.Fields(val)
			if connSet || len(f) != 3 || f[0] != "IN" || (f[1] != "IP4" && f[1] != "IP6") {
				return d, malformedSDP("the connection line")
			}
			a, err := netip.ParseAddr(f[2])
			if err != nil || a.Zone() != "" || a.Is4() != (f[1] == "IP4") || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() {
				return d, malformedSDP("the connection address")
			}
			connSet, conn = true, a.String()
		case 'm':
			if haveM {
				return d, unsupported("more than one stream")
			}
			f := strings.Fields(val)
			if len(f) < 3 || f[0] != "message" {
				return d, unsupported("a stream that is not a message stream")
			}
			if f[2] != "TCP/MSRP" && f[2] != "TCP/TLS/MSRP" {
				return d, unsupported("a message stream over " + f[2])
			}
			d.Secure = f[2] == "TCP/TLS/MSRP"
			if len(f) != 4 || f[3] != "*" {
				return d, malformedSDP("the media line")
			}
			p, err := strconv.Atoi(f[1])
			if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != f[1] {
				return d, malformedSDP("the port")
			}
			haveM, d.Port, proto = true, p, true
		case 'a':
			name, arg, _ := strings.Cut(val, ":")
			switch name {
			case "path":
				if havePath {
					return d, malformedSDP("a second path")
				}
				p, err := ParsePath(arg)
				if err != nil {
					return d, err
				}
				if len(p) != 1 {
					return d, unsupported("a path of more than one URI")
				}
				havePath, d.Path = true, p
			case "setup":
				if haveSetup || (arg != "active" && arg != "passive" && arg != "actpass") {
					return d, malformedSDP("the setup line")
				}
				haveSetup, d.Setup = true, arg
			case "accept-types":
				if haveTypes {
					return d, malformedSDP("a second accept-types line")
				}
				types := strings.Fields(arg)
				if len(types) == 0 || len(types) > maxSDPTypes {
					return d, malformedSDP("accept-types")
				}
				for _, t := range types {
					if !sdpMediaType.MatchString(t) {
						return d, malformedSDP("accept-types")
					}
				}
				haveTypes, d.Types = true, types
			case "sendonly", "recvonly":
				if arg != "" || d.Direction != "" {
					return d, malformedSDP("the direction")
				}
				d.Direction = name
			case "file-selector", "file-transfer-id", "file-disposition", "file-date", "file-range":
				if !sdpFileAttrs[name].MatchString(arg) || slices.ContainsFunc(d.File, func(a string) bool { return strings.HasPrefix(a, name+":") }) {
					return d, malformedSDP(name)
				}
				d.File = append(d.File, val)
			case "file-icon":
			case "sendrecv", "accept-wrapped-types", "max-size", "connection", "fingerprint", "mid", "label":
				// of no use to a relay that rewrites the stream
			default:
				return d, unsupported("the attribute " + name)
			}
		case 's', 't', 'i', 'u', 'e', 'p', 'b', 'r', 'z':
			// the session's name, times, contacts and bandwidth: dropped, the relay writes its own
		default: // k (an encryption key) and anything else
			return d, malformedSDP("a line of type " + string(typ))
		}
	}
	switch {
	case !haveO || !connSet:
		return d, malformedSDP("no origin or no connection address")
	case !haveM || !proto:
		return d, unsupported("no message stream")
	case !havePath:
		return d, malformedSDP("no path")
	case d.Path[0].Secure != d.Secure:
		return d, malformedSDP("the protocol and the path disagree on being secure")
	case !haveSetup:
		return d, malformedSDP("no setup")
	}
	d.Host = conn
	return d, nil
}

// Render is the description the relay sends on: its own address, port, path and role, the origin's session numbers of the stream it replaces, and the types
// it accepts (none: the line is left out). Nothing of the sender's address, port, path, user name or session name is in it.
func (d SDP) Render(host string, port int, path URI, setup string, types []string) string {
	fam := "IP4"
	if strings.Contains(host, ":") {
		fam = "IP6"
	}
	var b strings.Builder
	b.WriteString("v=0\r\n")
	fmt.Fprintf(&b, "o=- %s %s IN %s %s\r\n", d.SessID, d.SessVer, fam, host)
	b.WriteString("s=-\r\n")
	fmt.Fprintf(&b, "c=IN %s %s\r\n", fam, host)
	b.WriteString("t=0 0\r\n")
	proto := "TCP/MSRP"
	if path.Secure {
		proto = "TCP/TLS/MSRP"
	}
	fmt.Fprintf(&b, "m=message %d %s *\r\n", port, proto)
	if len(types) > 0 {
		b.WriteString("a=accept-types:" + strings.Join(types, " ") + "\r\n")
	}
	b.WriteString("a=path:" + path.String() + "\r\n")
	b.WriteString("a=setup:" + setup + "\r\n")
	if d.Direction != "" {
		b.WriteString("a=" + d.Direction + "\r\n")
	}
	for _, a := range d.File {
		b.WriteString("a=" + a + "\r\n")
	}
	return b.String()
}
