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
	"net/url"
	"regexp"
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
			out.WriteString(clean(l) + "\n")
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
		out.WriteString(name + ": " + clean(headerValue(strings.ToLower(name), value)) + "\n")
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
	sdpLine = regexp.MustCompile(`^([A-Za-z])=(.*)$`)
	sdpKey  = regexp.MustCompile(`(?i)(inline:|key-mgmt:|ice-pwd:).*$`)
)

// redactSDP keeps the lines that are SDP, without the keys of the media.
func redactSDP(body string) string {
	var out strings.Builder
	left := 0
	for _, l := range strings.Split(strings.TrimRight(body, "\n"), "\n") {
		f := sdpLine.FindStringSubmatch(l)
		switch {
		case f == nil:
			if l != "" {
				left++
			}
		case strings.EqualFold(f[1], "k"):
			out.WriteString("k=" + removed + "\n")
		case strings.Contains(strings.ToLower(l), "crypto") && !strings.Contains(strings.ToLower(l), "inline:"): // a key in a form that is not known
			out.WriteString(f[1] + "=" + removed + "\n")
		default:
			out.WriteString(clean(sdpKey.ReplaceAllString(l, "${1}"+removed)) + "\n")
		}
	}
	if left > 0 {
		fmt.Fprintf(&out, "[%d lines that are not SDP, not shown]\n", left)
	}
	return out.String()
}

var (
	geoURI    = regexp.MustCompile(`(?i)geo:[^>;,\s"]*(,[^>;\s"]*)?`)
	angleURI  = regexp.MustCompile(`<([^>]*)>`)
	authParam = regexp.MustCompile(`(?i)(?:^|[\s,])((?:username|realm|uri|algorithm|qop|opaque|nc)\s*=\s*(?:"[^"]*"|[^\s,"]+))`)
)

func headerValue(name, v string) string {
	switch name {
	case "authorization", "proxy-authorization":
		scheme, rest, _ := strings.Cut(v, " ")
		if !strings.EqualFold(scheme, "digest") {
			return scheme + " " + removed
		}
		var kept []string
		for _, f := range authParam.FindAllStringSubmatch(rest, -1) {
			kept = append(kept, f[1])
		}
		return scheme + " " + strings.Join(append(kept, "response="+removed), ", ")
	case "geolocation":
		return cutPlaces(v)
	case "p-access-network-info", "cellular-network-info":
		access, _, more := strings.Cut(v, ";") // the parameters hold the cell the caller is in
		if more {
			return access + "; " + removed
		}
		return access
	case "call-info":
		if strings.Contains(strings.ToLower(v), "emergencycalldata") { // the address of the data of the caller, that anyone who has it can fetch
			return cutPlaces(v)
		}
	}
	return geoURI.ReplaceAllString(v, "geo:"+removed)
}

// cutPlaces keeps of each address its scheme and host: what follows can be a key to the location. An address of a part of the message (cid:) stays.
func cutPlaces(v string) string {
	if !strings.Contains(v, "<") {
		return cutPlace(v)
	}
	return geoURI.ReplaceAllString(angleURI.ReplaceAllStringFunc(v, func(s string) string { return "<" + cutPlace(s[1:len(s)-1]) + ">" }), "geo:"+removed)
}

func cutPlace(s string) string {
	s = strings.TrimSpace(s)
	scheme, rest, ok := strings.Cut(s, ":")
	switch l := strings.ToLower(scheme); {
	case !ok:
		return removed
	case l == "cid" || l == "urn":
		return s
	case strings.HasPrefix(rest, "//"):
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			return u.Scheme + "://" + u.Host + "/" + removed
		}
	case l == "sip" || l == "sips" || l == "pres":
		if _, host, ok := strings.Cut(rest, "@"); ok {
			host, _, _ = strings.Cut(host, ";")
			host, _, _ = strings.Cut(host, "?")
			return scheme + ":" + removed + "@" + host
		}
	}
	if headerName.MatchString(scheme) {
		return scheme + ":" + removed
	}
	return removed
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
