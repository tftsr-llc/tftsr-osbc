// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/url"
	"slices"
	"strings"
)

// Bounds on what is taken from a SIP request.
const (
	maxBody         = 128 << 10
	maxGeolocation  = 4096
	maxLocationURIs = 16
	maxURILen       = 512
	maxParts        = 16
	maxNesting      = 3
)

var (
	// ErrRoutingNotAllowed: the request says Geolocation-Routing: no (RFC 6442).
	ErrRoutingNotAllowed = errors.New("the sender does not allow routing on the location")
	// ErrBadLocation: the request carries a location that cannot be used.
	ErrBadLocation = errors.New("the location cannot be read")
)

const redacted = "[location redacted]"

var redactedJSON = []byte(`"` + redacted + `"`)

// HeaderValues are the values of a header field that names a location.
type HeaderValues []string

// MarshalJSON keeps a location out of a JSON dump.
func (HeaderValues) MarshalJSON() ([]byte, error) { return redactedJSON, nil }

// Body is a SIP message body, which can hold the location.
type Body []byte

// MarshalJSON keeps a location out of a JSON dump.
func (Body) MarshalJSON() ([]byte, error) { return redactedJSON, nil }

// References are location URIs.
type References []string

// MarshalJSON keeps them out of a JSON dump.
func (References) MarshalJSON() ([]byte, error) { return redactedJSON, nil }

// Message is what a SIP request says about the caller's location.
type Message struct {
	Geolocation        HeaderValues // the values of the Geolocation header fields, in order
	GeolocationRouting string
	ContentType        string
	ContentID          string
	Body               Body
}

// Format keeps a Message out of logs: it holds the location.
func (Message) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, redacted) }

// LogValue does the same for log/slog.
func (Message) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalJSON does the same for encoding/json. Reading a Message from JSON is unaffected.
func (Message) MarshalJSON() ([]byte, error) { return redactedJSON, nil }

// Location is a checked location, written again for a LoST query. Only this package makes one.
type Location struct{ profile, xml string }

// Profile is the LoST location profile: geodetic-2d or civic.
func (l Location) Profile() string { return l.profile }

// Format keeps the location out of logs.
func (Location) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, redacted) }

// LogValue does the same for log/slog.
func (Location) LogValue() slog.Value { return slog.StringValue(redacted) }

// Extraction is what Extract found.
type Extraction struct {
	Location *Location // nil: no location by value
	// References are the location URIs by reference (https, http, sip, sips) the request names. They are never fetched here.
	References References
}

// Format keeps the location and its references out of logs.
func (Extraction) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, redacted) }

// LogValue does the same for log/slog.
func (Extraction) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalJSON does the same for encoding/json.
func (Extraction) MarshalJSON() ([]byte, error) { return redactedJSON, nil }

type pidfPart struct {
	id  string
	doc []byte
}

// Extract takes the location out of a request: the PIDF-LO part a Geolocation cid: names, else any PIDF-LO part, else a geo: URI.
// A candidate that cannot be read is passed over; ErrBadLocation is the answer when there were candidates and none could be read.
func Extract(m Message) (Extraction, error) {
	var out Extraction
	if strings.EqualFold(strings.TrimSpace(m.GeolocationRouting), "no") {
		return out, ErrRoutingNotAllowed
	}
	size := 0
	for _, h := range m.Geolocation {
		size += len(h)
	}
	if size > maxGeolocation {
		return out, ErrBadLocation
	}
	var cids, geos []string
	for _, uri := range locationURIs(m.Geolocation) {
		scheme, rest, _ := strings.Cut(uri, ":")
		switch strings.ToLower(scheme) {
		case "cid":
			if id, err := url.PathUnescape(rest); err == nil {
				cids = append(cids, id)
			}
		case "geo":
			geos = append(geos, rest)
		case "http", "https", "sip", "sips":
			if len(uri) <= maxURILen {
				out.References = append(out.References, uri)
			}
		}
	}

	var c collector
	if len(m.Body) > maxBody {
		c.bad = true
	} else {
		c.add(m.ContentType, m.ContentID, m.Body, 0)
	}
	for _, p := range inOrder(c.parts, cids) {
		l, err := ParsePIDFLO(p.doc)
		if err == nil {
			out.Location = &l
			return out, nil
		}
		c.bad = c.bad || !errors.Is(err, errNoLocation)
	}
	for _, g := range geos {
		if l, err := geoURI(g); err == nil {
			out.Location = &l
			return out, nil
		}
		c.bad = true
	}
	if c.bad {
		return out, ErrBadLocation
	}
	return out, nil
}

// inOrder puts the parts the header names first, in the header's order.
func inOrder(parts []pidfPart, cids []string) []pidfPart {
	out := make([]pidfPart, 0, len(parts))
	used := make([]bool, len(parts))
	for _, id := range cids {
		if i := slices.IndexFunc(parts, func(p pidfPart) bool { return p.id == id }); i >= 0 && !used[i] {
			out, used[i] = append(out, parts[i]), true
		}
	}
	for i, p := range parts {
		if !used[i] {
			out = append(out, p)
		}
	}
	return out
}

// locationURIs returns the <...> values of the header fields.
func locationURIs(headers []string) []string {
	var out []string
	for _, h := range headers {
		for len(out) < maxLocationURIs {
			_, after, ok := strings.Cut(h, "<")
			if !ok {
				break
			}
			uri, rest, ok := strings.Cut(after, ">")
			if !ok {
				break
			}
			out, h = append(out, strings.TrimSpace(uri)), rest
		}
	}
	return out
}

// collector gathers the PIDF-LO bodies of a message, multiparts included.
type collector struct {
	parts []pidfPart
	count int
	bad   bool
}

func (c *collector) add(contentType, id string, body []byte, depth int) {
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return
	}
	switch {
	case mt == "application/pidf+xml":
		c.parts = append(c.parts, pidfPart{id: strings.Trim(strings.TrimSpace(id), "<>"), doc: body})
	case strings.HasPrefix(mt, "multipart/") && params["boundary"] != "" && depth < maxNesting:
		r := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		for c.count < maxParts {
			p, err := r.NextRawPart()
			if err != nil {
				return
			}
			c.count++
			b, err := io.ReadAll(p)
			if err != nil {
				return
			}
			partType := p.Header.Get("Content-Type")
			if b, err = decode(p.Header.Get("Content-Transfer-Encoding"), b); err != nil {
				c.bad = c.bad || holdsLocation(partType)
				continue
			}
			c.add(partType, p.Header.Get("Content-ID"), b, depth+1)
		}
	}
}

var errEncoding = errors.New("unsupported transfer encoding")

// decode undoes a part's transfer encoding; the result is never larger than the part.
func decode(encoding string, b []byte) ([]byte, error) {
	switch strings.ToLower(encoding) {
	case "", "7bit", "8bit", "binary":
		return b, nil
	case "base64":
		return io.ReadAll(base64.NewDecoder(base64.StdEncoding, bytes.NewReader(b)))
	}
	return nil, errEncoding
}

// holdsLocation says whether a part of this type could carry the location.
func holdsLocation(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	return err == nil && (mt == "application/pidf+xml" || strings.HasPrefix(mt, "multipart/"))
}

// geoURI reads a geo: URI (RFC 5870) without its scheme; an uncertainty makes it a circle.
func geoURI(s string) (Location, error) {
	fields := strings.Split(s, ";")
	c := strings.Split(fields[0], ",")
	if len(c) != 2 && len(c) != 3 {
		return Location{}, errBadShape
	}
	p, err := pos(c, len(c))
	if err != nil {
		return Location{}, err
	}
	name, body := "Point", "<gml:pos>"+p+"</gml:pos>"
	for _, f := range fields[1:] {
		k, v, _ := strings.Cut(f, "=")
		switch strings.ToLower(k) {
		case "crs":
			if !strings.EqualFold(v, "wgs84") {
				return Location{}, errBadShape
			}
		case "u":
			r, err := number(v, 0, maxLength)
			if err != nil {
				return Location{}, err
			}
			if strings.Trim(r, "0.+-") != "" {
				name = "Circle"
				body = "<gml:pos>" + p + `</gml:pos><gs:radius uom="` + uomMetres + `">` + r + "</gs:radius>"
			}
		}
	}
	return geodetic(name, body), nil
}
