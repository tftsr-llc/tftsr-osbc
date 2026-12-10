// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	contentType = "application/lost+xml"
	nsLoST      = "urn:ietf:params:xml:ns:lost1"
	nsIDs       = "urn:emergency:xml:ns:lostExt:Ids"

	maxMappingURIs = 16
	maxServiceLen  = 256
	maxIDLen       = 256
)

var (
	errService   = errors.New("not an emergency service URN")
	errRedirect  = errors.New("the server redirects elsewhere")
	errRejected  = errors.New("the server has no mapping for the query")
	errServer    = errors.New("the server reports a failure")
	errMalformed = errors.New("the answer is not a usable LoST response")

	serviceRe = regexp.MustCompile(`^urn:(service:(test\.)?sos|emergency:service:[a-z0-9_-]+)(\.[a-z0-9_-]+)*$`)
)

func canonicalService(s string) (string, error) {
	s = strings.ToLower(s)
	if len(s) > maxServiceLen || !serviceRe.MatchString(s) {
		return "", errService
	}
	return s, nil
}

func isToken(s string) bool {
	return s != "" && len(s) <= maxIDLen && utf8.ValidString(s) &&
		!strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || r == 0xfffe || r == 0xffff })
}

// buildFindService writes the query: recursive, boundaries by reference (the call is waiting), and the call and incident identifiers
// (NENA-STA-010 3.4.10.4) when both can be sent.
func buildFindService(l Location, service, callID, incidentID string) ([]byte, error) {
	service, err := canonicalService(service)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` +
		`<findService xmlns="` + nsLoST + `" recursive="true" serviceBoundary="reference">` +
		`<location id="loc1" profile="` + l.profile + `">` + l.xml + `</location>` +
		`<service>` + service + `</service>`)
	if isToken(callID) && isToken(incidentID) {
		b.WriteString(`<ids:emergencyCallIncidentId xmlns:ids="` + nsIDs + `" callId="` + escape(callID) +
			`" incidentTrackingId="` + escape(incidentID) + `"/>`)
	}
	b.WriteString(`</findService>`)
	return []byte(b.String()), nil
}

type expiry struct {
	at       time.Time
	noCache  bool
	noExpiry bool
}

// response is the first mapping of a findServiceResponse. Its URIs are only ever compared with the configured ones.
type response struct {
	uris    []string
	expires expiry
}

// parseResponse reads an answer to a findService query. A redirect and an errors document are failures.
func parseResponse(b []byte) (response, error) {
	var out response
	root, err := parseXML(b)
	if err != nil || root.name.Space != nsLoST {
		return out, errMalformed
	}
	switch root.name.Local {
	case "redirect":
		return out, errRedirect
	case "errors":
		return out, errorKind(root)
	case "findServiceResponse":
	default:
		return out, errMalformed
	}
	m := root.child(nsLoST, "mapping") // the first is the most specific (NENA-STA-010 4.3.2.1)
	if m == nil {
		return out, errMalformed
	}
	switch e := m.attribute("expires"); e {
	case "NO-CACHE":
		out.expires.noCache = true
	case "NO-EXPIRATION":
		out.expires.noExpiry = true
	default:
		if out.expires.at, err = time.Parse(time.RFC3339Nano, e); err != nil {
			return response{}, errMalformed
		}
	}
	for _, u := range m.childrenNamed(nsLoST, "uri") {
		v := u.value()
		if len(out.uris) == maxMappingURIs || len(v) > maxURILen {
			return response{}, errMalformed
		}
		out.uris = append(out.uris, v)
	}
	return out, nil
}

// errorKind separates what is wrong with the query from what is wrong with the server. The server's message is dropped.
func errorKind(root *node) error {
	if len(root.children) == 0 {
		return errMalformed
	}
	switch root.children[0].name.Local {
	case "notFound", "locationInvalid", "SRSInvalid", "serviceNotImplemented", "locationProfileUnrecognized", "badRequest":
		return errRejected
	}
	return errServer
}
