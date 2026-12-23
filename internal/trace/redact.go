// SPDX-License-Identifier: AGPL-3.0-only

// Package trace is the on-demand SIP trace (docs/TRACE.md): what may be shown of a message, and the messages of a trace, in memory only.
package trace

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	removed  = "[removed]"
	maxParts = 20 // of a multipart body
)

// Redact is the text of a SIP message that may be shown (owner, 2026-12-22): the headers and the SDP without the encryption keys. The location of the caller and
// every other body are left out, and so are the parts of a header that a password can be guessed from or a location be fetched with. What cannot be read for sure is
// left out: the message comes from the network, and a caller must not be able to write one whose body is taken for something else than it is.
func Redact(m string) string {
	// a line ends at CR, LF or both, as the most tolerant reader takes it: a body can then never pass for a part of the headers
	m = strings.ReplaceAll(strings.ReplaceAll(m, "\r\n", "\n"), "\r", "\n")
	head, body, _ := strings.Cut(m, "\n\n")
	var lines []string
	for i, l := range strings.Split(head, "\n") {
		if i > 0 && len(lines) > 1 && (strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t")) { // a folded header is one line
			lines[len(lines)-1] += " " + strings.TrimSpace(l)
			continue
		}
		lines = append(lines, l)
	}
	var out strings.Builder
	var types []string
	encoded := false
	for i, l := range lines {
		if i == 0 {
			out.WriteString(clean(startLine(l)) + "\n")
			continue
		}
		name, value, ok := strings.Cut(l, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || !headerName.MatchString(name) {
			out.WriteString("[a line that is not a header, not shown]\n")
			continue
		}
		switch strings.ToLower(name) {
		case "content-type", "c":
			types = append(types, value)
		case "content-encoding", "e":
			encoded = encoded || !strings.EqualFold(value, "identity")
		}
		out.WriteString(name + ": " + clean(noPlace(headerValue(strings.ToLower(name), value))) + "\n")
	}
	if body == "" {
		return out.String()
	}
	out.WriteString("\n")
	if len(types) != 1 || encoded {
		out.WriteString(notShown("a body", len(body)))
		return out.String()
	}
	out.WriteString(redactBody(types[0], body, true))
	return out.String()
}

var headerName = regexp.MustCompile("^[A-Za-z0-9.!%*_+`'~-]{1,64}$")

func notShown(what string, n int) string {
	return fmt.Sprintf("[%s of %d bytes, not shown]\n", clean(what), n)
}

// redactBody is what is shown of a body of the type: an SDP without its keys, the SDP parts of a multipart, and the type and size of anything else.
func redactBody(contentType, body string, outer bool) string {
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return notShown("a body", len(body))
	}
	switch {
	case mt == "application/sdp":
		return redactSDP(body)
	case outer && strings.HasPrefix(mt, "multipart/") && params["boundary"] != "":
		var out strings.Builder
		r := multipart.NewReader(strings.NewReader(body), params["boundary"])
		for range maxParts {
			p, err := r.NextRawPart()
			if err != nil {
				if !errors.Is(err, io.EOF) {
					out.WriteString("[the rest of the body cannot be read, not shown]\n")
				}
				return out.String()
			}
			b, err := io.ReadAll(p)
			if err != nil {
				out.WriteString("[the rest of the body cannot be read, not shown]\n")
				return out.String()
			}
			ct, enc := p.Header["Content-Type"], p.Header.Get("Content-Transfer-Encoding")
			out.WriteString("--- part of the body\n")
			if len(ct) != 1 || p.Header.Get("Content-Encoding") != "" || (enc != "" && !plainEncoding[strings.ToLower(enc)]) {
				out.WriteString(notShown("a body", len(b)))
				continue
			}
			out.WriteString(redactBody(ct[0], string(b), false))
		}
		out.WriteString("[more parts, not shown]\n")
		return out.String()
	}
	return notShown(mt, len(body))
}

var plainEncoding = map[string]bool{"7bit": true, "8bit": true, "binary": true}

var (
	sdpLine   = regexp.MustCompile(`^([A-Za-z])=(.*)$`)
	sdpAttr   = regexp.MustCompile(`^([A-Za-z0-9-]{1,40})(?::(.*))?$`)
	sdpCrypto = regexp.MustCompile(`(?i)^([0-9]{1,9})\s+((?:AES|AEAD|F8|SEED|ARIA|NULL|DOUBLE)_[A-Z0-9_]{1,60})(?:\s|$)`)
	sdpCaps   = regexp.MustCompile(`^[A-Za-z0-9=|,/\[\] -]*$`)
	sdpSecret = regexp.MustCompile(`(?i)key|salt|cryp|pass|secret|token`)
)

// The lines and the attributes of an SDP that are shown with their value. Of any other the name alone is shown: a key can be in an attribute nobody here knows.
const sdpLines = "vostcbrzma"

var sdpAttrs = map[string]bool{
	"rtpmap": true, "ptime": true, "maxptime": true, "minptime": true, "sendrecv": true, "sendonly": true, "recvonly": true, "inactive": true, "rtcp": true, "rtcp-mux": true,
	"rtcp-mux-only": true, "rtcp-rsize": true, "rtcp-fb": true, "rtcp-xr": true, "setup": true, "connection": true, "fingerprint": true, "mid": true, "group": true, "candidate": true,
	"remote-candidates": true, "ice-ufrag": true, "ice-lite": true, "ice-options": true, "end-of-candidates": true, "extmap": true, "ssrc": true, "ssrc-group": true, "msid": true,
	"msid-semantic": true, "label": true, "content": true, "lang": true, "hlang-send": true, "hlang-recv": true, "sqn": true, "cdsc": true, "silencesupp": true, "curr": true, "des": true,
	"conf": true, "path": true, "accept-types": true, "accept-wrapped-types": true, "max-size": true, "framerate": true, "framesize": true, "imageattr": true, "direction": true,
	"record": true, "recordpref": true, "t38faxversion": true, "t38maxbitrate": true, "t38faxratemanagement": true, "t38faxmaxbuffer": true, "t38faxmaxdatagram": true,
	"t38faxudpec": true, "t38faxfillbitremoval": true, "t38faxtranscodingmmr": true, "t38faxtranscodingjbig": true,
}

// redactSDP keeps the lines that are SDP, without the keys of the media.
func redactSDP(body string) string {
	var out strings.Builder
	left := 0
	for _, l := range strings.Split(strings.TrimRight(body, "\n"), "\n") {
		f := sdpLine.FindStringSubmatch(l)
		if f == nil {
			if l != "" {
				left++
			}
			continue
		}
		v := removed
		switch t := strings.ToLower(f[1]); {
		case t == "a":
			v = sdpAttribute(f[2])
		case strings.Contains(sdpLines, t):
			v = noPlace(f[2])
		}
		out.WriteString(f[1] + "=" + clean(v) + "\n")
	}
	if left > 0 {
		fmt.Fprintf(&out, "[%d lines that are not SDP, not shown]\n", left)
	}
	return out.String()
}

func sdpAttribute(a string) string {
	f := sdpAttr.FindStringSubmatch(strings.TrimSpace(a))
	if f == nil {
		return removed
	}
	name, v := f[1], f[2]
	if v == "" {
		return name
	}
	switch l := strings.ToLower(name); {
	case l == "crypto":
		if c := sdpCrypto.FindStringSubmatch(v); c != nil {
			return name + ":" + c[1] + " " + c[2] + " " + removed
		}
	case l == "fmtp":
		parts := strings.Split(v, ";")
		for i, p := range parts {
			if !sdpSecret.MatchString(p) {
				continue
			}
			parts[i] = " " + removed
			if format, _, ok := strings.Cut(strings.TrimSpace(p), " "); i == 0 && ok && !sdpSecret.MatchString(format) {
				parts[i] = format + " " + removed
			}
		}
		return name + ":" + noPlace(strings.Join(parts, ";"))
	case l == "tcap" || l == "pcfg" || l == "acfg": // these can hold another attribute: only their numbers and profiles are shown
		if sdpCaps.MatchString(v) && !sdpSecret.MatchString(v) {
			return name + ":" + v
		}
	case sdpAttrs[l]:
		return name + ":" + noPlace(v)
	}
	return name + ":" + removed
}

var (
	geoURI     = regexp.MustCompile(`(?i)geo:[^>]*`)
	webURI     = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*)://([^<>]*)`)
	uriSecret  = regexp.MustCompile(`(?i)(sips?:[^:@<>]*):[^<>]*@`) // the password of a SIP address
	uriHeaders = regexp.MustCompile(`(?i)(<(?:sips?|tel|pres|im):[^<>?]*)\?([^<>]*)`)
	uriBare    = regexp.MustCompile(`(?i)((?:sips?|tel|pres|im):[^<>?\s"]*\s*)\?([^<>\s"]*)`) // with no brackets it ends at a space or a quote
	uriReason  = regexp.MustCompile(`(?i)^reason=((?:SIP|Q\.850)\s*;\s*cause\s*=\s*[0-9]{1,3})(?:\s*;.*)?$`)
	cellID     = regexp.MustCompile(`(?i)([a-z0-9_-]*(?:cell[-_]?id|cgi-3gpp)[a-z0-9_-]*\s*=\s*)(?:"[^"]*"|[^;,>]+)`)
	percent    = regexp.MustCompile(`(?i)%[0-9a-f]{2}`)
	angleURI   = regexp.MustCompile(`<([^<>]*)>`)
	partURI    = regexp.MustCompile(`(?i)^(?:cid|urn):[a-z0-9.@:_~+%-]+$`)
	hostPort   = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]{1,255}$`)
	accessType = regexp.MustCompile(`^[A-Za-z0-9.-]{1,64}$`)
	purpose    = regexp.MustCompile(`(?i);\s*purpose\s*=\s*"?([a-z0-9.-]{1,64})`)
	authScheme = regexp.MustCompile(`(?is)^(digest|bearer|basic)\s+(.*)$`)
	authParam  = regexp.MustCompile(`^\s*([A-Za-z-]+)\s*=\s*("[^"\\]*"|[A-Za-z0-9._-]+)\s*$`)
	secretName = regexp.MustCompile(`(?i)auth|token|secret|passw|key|cookie|user-to-user`)
	placeName  = regexp.MustCompile(`(?i)location|latitude|longitude|cell-?id|civic|pidf|gps|coord|geoloc|(?:^|[-_])(?:geo|loc|position|pos|lat|lon|long)(?:[-_]|$)`)
)

// startLine keeps the method and the version, and the address as any other.
func startLine(l string) string {
	if strings.HasPrefix(strings.ToUpper(l), "SIP/") {
		return noPlace(l)
	}
	method, rest, ok := strings.Cut(l, " ")
	i := strings.LastIndex(rest, " ")
	if !ok || i < 0 {
		return noPlace(l)
	}
	uri := removed
	if !strings.ContainsAny(rest[:i], "<> \t") { // else it is no address
		uri = strings.TrimSuffix(strings.TrimPrefix(noPlace("<"+rest[:i]+">"), "<"), ">")
	}
	return noPlace(method) + " " + uri + noPlace(rest[i:])
}

// noPlace is a text without what can be, or lead to, the location of the caller wherever it stands: a geo address, the path of a web address, and the headers
// inside a SIP address. When one is there in an encoded form, nothing of the text is shown.
func noPlace(v string) string {
	v = uriSecret.ReplaceAllString(v, "${1}:"+removed+"@")
	v = cutURIHeaders(uriBare, cutURIHeaders(uriHeaders, v))
	v = cellID.ReplaceAllString(v, "${1}"+removed)
	v = geoURI.ReplaceAllString(v, "[a place, not shown]")
	v = webURI.ReplaceAllStringFunc(v, cutWeb)
	plain := v
	for range 5 {
		next := unescape(plain)
		if next == plain {
			return v
		}
		if geoURI.MatchString(next) || webURI.MatchString(next) {
			return removed
		}
		plain = next
	}
	return removed
}

func unescape(s string) string {
	return percent.ReplaceAllStringFunc(s, func(e string) string {
		b, err := strconv.ParseUint(e[1:], 16, 8)
		if err != nil {
			return e
		}
		return string([]byte{byte(b)})
	})
}

// cutURIHeaders takes the headers out of the SIP addresses that uri finds. The cause of a diversion stays, as numbers only.
func cutURIHeaders(uri *regexp.Regexp, v string) string {
	return uri.ReplaceAllStringFunc(v, func(m string) string {
		f := uri.FindStringSubmatch(m)
		var kept []string
		cut := false
		for _, h := range strings.Split(f[2], "&") {
			if r := uriReason.FindStringSubmatch(unescape(h)); r != nil {
				kept = append(kept, "Reason="+r[1])
			} else {
				cut = true
			}
		}
		if cut {
			kept = append(kept, removed)
		}
		return f[1] + "?" + strings.Join(kept, "&")
	})
}

// cutWeb keeps the scheme and the host of an address: what follows can be a key to what it leads to.
func cutWeb(s string) string {
	scheme, rest, _ := strings.Cut(s, "://")
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	host := strings.TrimSpace(rest[strings.LastIndex(rest, "@")+1:])
	if !hostPort.MatchString(host) {
		return scheme + ":" + removed
	}
	return scheme + "://" + host + "/" + removed
}

func headerValue(name, v string) string {
	if strings.HasSuffix(name, "network-info") { // P-Access-Network-Info and its kin: the parameters hold the cell the caller is in
		access, _, more := strings.Cut(v, ";")
		access = strings.TrimSpace(access)
		if !accessType.MatchString(access) {
			return removed
		}
		if more {
			return access + "; " + removed
		}
		return access
	}
	switch name {
	case "authorization", "proxy-authorization":
		return authValue(v, "username", "realm", "uri", "algorithm", "qop", "nc")
	case "www-authenticate", "proxy-authenticate":
		return authValue(v, "realm", "algorithm", "qop", "stale")
	case "authentication-info", "proxy-authentication-info":
		return authParams(v, "qop", "nc")
	case "geolocation-routing", "geolocation-error":
		return v
	case "call-info":
		return cutPlaces(v)
	}
	switch {
	case secretName.MatchString(name):
		return removed
	case placeName.MatchString(name):
		return cutPlaces(v)
	}
	return v
}

func authValue(v string, keep ...string) string {
	f := authScheme.FindStringSubmatch(v)
	switch {
	case f == nil:
		return removed
	case !strings.EqualFold(f[1], "digest"):
		return f[1] + " " + removed
	}
	return f[1] + " " + authParams(f[2], keep...)
}

// authParams keeps the parameters of the list; a password can be guessed with the others, and two of them can be keys. It reads them one after the other, so that
// what stands inside the quotes of one is not taken for another.
func authParams(v string, keep ...string) string {
	var kept []string
	quoted, from := false, 0
	take := func(p string) {
		if f := authParam.FindStringSubmatch(p); f != nil && slices.Contains(keep, strings.ToLower(f[1])) {
			kept = append(kept, f[1]+"="+f[2])
		}
	}
	for i := 0; i < len(v); i++ {
		switch {
		case quoted && v[i] == '\\':
			i++
		case v[i] == '"':
			quoted = !quoted
		case v[i] == ',' && !quoted:
			take(v[from:i])
			from = i + 1
		}
	}
	take(v[from:])
	return strings.Join(append(kept, "[the rest is not shown]"), ", ")
}

// cutPlaces writes the addresses of a header anew, each with its scheme and host only, and the purpose it is given for. An address of a part of the message (cid:)
// stays. Anything else in the header is left out, and all of it when the brackets do not match.
func cutPlaces(v string) string {
	if !strings.ContainsAny(v, "<>") {
		return cutPlace(v)
	}
	at := angleURI.FindAllStringSubmatchIndex(v, -1)
	if len(at) != strings.Count(v, "<") || len(at) != strings.Count(v, ">") {
		return removed
	}
	out := make([]string, 0, len(at))
	for i, m := range at {
		end := len(v)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		e := "<" + cutPlace(v[m[2]:m[3]]) + ">"
		if p := purpose.FindStringSubmatch(v[m[1]:end]); p != nil {
			e += ";purpose=" + p[1]
		}
		out = append(out, e)
	}
	return strings.Join(out, ", ")
}

func cutPlace(s string) string {
	s = strings.TrimSpace(s)
	if partURI.MatchString(s) {
		return s
	}
	scheme, rest, ok := strings.Cut(s, ":")
	if !ok || !accessType.MatchString(scheme) {
		return removed
	}
	if strings.HasPrefix(rest, "//") {
		return cutWeb(s)
	}
	switch strings.ToLower(scheme) {
	case "sip", "sips", "pres":
		if _, host, ok := strings.Cut(rest, "@"); ok {
			if i := strings.IndexAny(host, ";?"); i >= 0 {
				host = host[:i]
			}
			if hostPort.MatchString(host) {
				return scheme + ":" + removed + "@" + host
			}
		}
	}
	return scheme + ":" + removed
}

// clean makes a text from the network safe to keep and to show: control characters and bytes that are not UTF-8 become a question mark.
func clean(s string) string {
	return string(bytes.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if r < 0x20 || (r >= 0x7f && r < 0xa0) || r == 0xfffd || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return '?'
		}
		return r
	}, []byte(s)))
}
