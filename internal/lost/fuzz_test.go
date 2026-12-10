// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"testing"
)

func wellFormed(b []byte) bool {
	d := xml.NewDecoder(strings.NewReader(string(b)))
	for {
		if _, err := d.Token(); err != nil {
			return errors.Is(err, io.EOF)
		}
	}
}

// Whatever is accepted must build a well-formed query.
func FuzzParsePIDFLO(f *testing.F) {
	f.Add(pidf(point2D))
	f.Add(pidf(civic))
	f.Add(pidf(`<gs:Circle ` + srs2 + `><gml:pos>1 1</gml:pos><gs:radius ` + metres + `>5</gs:radius></gs:Circle>`))
	f.Add([]byte(`<!DOCTYPE a><a/>`))
	f.Fuzz(func(t *testing.T, in []byte) {
		l, err := ParsePIDFLO(in)
		if err != nil {
			return
		}
		b, err := buildFindService(l, "urn:service:sos", "a", "b")
		if err != nil || !wellFormed(b) {
			t.Fatalf("%v: %q", err, b)
		}
	})
}

func FuzzExtract(f *testing.F) {
	ct, body := multipartBody([3]string{"application/pidf+xml", "a@x", pointAt("1")})
	f.Add("<cid:a@x>", ct, body)
	f.Add("<geo:1,2;u=3>", "", []byte(nil))
	f.Fuzz(func(t *testing.T, geo, ct string, body []byte) {
		e, err := Extract(Message{Geolocation: []string{geo}, ContentType: ct, Body: body})
		if err == nil && e.Location != nil {
			if b, err := buildFindService(*e.Location, "urn:service:sos", "", ""); err != nil || !wellFormed(b) {
				t.Fatalf("%v: %q", err, b)
			}
		}
	})
}

func FuzzParseResponse(f *testing.F) {
	f.Add([]byte(found("NO-CACHE", "sip:911@a")))
	f.Add([]byte(`<errors xmlns="urn:ietf:params:xml:ns:lost1"><notFound/></errors>`))
	f.Add([]byte(`<redirect xmlns="urn:ietf:params:xml:ns:lost1"/>`))
	f.Fuzz(func(t *testing.T, in []byte) {
		r, err := parseResponse(in)
		if err != nil {
			return
		}
		for _, u := range r.uris {
			if len(u) > maxURILen {
				t.Fatalf("uri of %d bytes", len(u))
			}
			if n, err := NormalizeURI(u); err == nil {
				if again, err := NormalizeURI(n); err != nil || again != n {
					t.Fatalf("not stable: %q %q %v", n, again, err)
				}
			}
		}
	})
}
