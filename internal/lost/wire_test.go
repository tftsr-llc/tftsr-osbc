// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"encoding/xml"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestBuildFindService(t *testing.T) {
	l, err := ParsePIDFLO(pidf(civic))
	if err != nil {
		t.Fatal(err)
	}
	b, err := buildFindService(l, "urn:service:sos", `urn:emergency:uid:callid:a"<b:example.com`, "urn:emergency:uid:incidentid:abc:example.com")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		XMLName   xml.Name `xml:"urn:ietf:params:xml:ns:lost1 findService"`
		Recursive string   `xml:"recursive,attr"`
		Boundary  string   `xml:"serviceBoundary,attr"`
		Location  struct {
			Profile string `xml:"profile,attr"`
			ID      string `xml:"id,attr"`
		} `xml:"urn:ietf:params:xml:ns:lost1 location"`
		Service string `xml:"urn:ietf:params:xml:ns:lost1 service"`
		IDs     struct {
			Call     string `xml:"callId,attr"`
			Incident string `xml:"incidentTrackingId,attr"`
		} `xml:"urn:emergency:xml:ns:lostExt:Ids emergencyCallIncidentId"`
	}
	if err := xml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Recursive != "true" || doc.Boundary != "reference" || doc.Location.Profile != "civic" || doc.Location.ID == "" ||
		doc.Service != "urn:service:sos" || doc.IDs.Call != `urn:emergency:uid:callid:a"<b:example.com` || doc.IDs.Incident == "" {
		t.Fatalf("%+v\n%s", doc, b)
	}
}

// Without both identifiers, or with one that is not a token, the extension is left out: the query itself still goes.
func TestBuildFindServiceOmitsBadIDs(t *testing.T) {
	l, _ := ParsePIDFLO(pidf(point2D))
	for _, ids := range [][2]string{{"", ""}, {"a", ""}, {"a b", "c"}, {"a\x01", "c"}, {strings.Repeat("a", 300), "c"}, {"\xff", "c"}} {
		b, err := buildFindService(l, "urn:service:test.sos.fire", ids[0], ids[1])
		if err != nil || strings.Contains(string(b), "emergencyCallIncidentId") {
			t.Errorf("%q: %v %s", ids, err, b)
		}
	}
}

func TestBuildFindServiceRefusesServices(t *testing.T) {
	l, _ := ParsePIDFLO(pidf(point2D))
	for _, s := range []string{"", "urn:service:counseling", "sip:911@x", "urn:service:sos<", "urn:service:sosx", "urn:service:" + strings.Repeat("a", 300)} {
		if _, err := buildFindService(l, s, "", ""); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	for _, s := range []string{"urn:service:sos", "URN:SERVICE:SOS.police", "urn:service:test.sos", "urn:emergency:service:sos", "urn:emergency:service:responder.police"} {
		if _, err := buildFindService(l, s, "", ""); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
}

const lostNSAttr = `xmlns="urn:ietf:params:xml:ns:lost1"`

func found(expires string, uris ...string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><findServiceResponse ` + lostNSAttr + `><mapping expires="` + expires + `" source="s" sourceId="i"><service>urn:service:sos</service>`)
	for _, u := range uris {
		b.WriteString("<uri>" + u + "</uri>")
	}
	b.WriteString(`</mapping><path><via source="a"/></path></findServiceResponse>`)
	return b.String()
}

func TestParseResponse(t *testing.T) {
	r, err := parseResponse([]byte(found("2030-01-02T03:04:05.000Z", " sip:a@h ", "tel:+1-911")))
	if err != nil || len(r.uris) != 2 || r.uris[0] != "sip:a@h" || !r.expires.at.Equal(time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Fatalf("%v %+v", err, r)
	}
	if r, err = parseResponse([]byte(found("NO-CACHE", "sip:a@h"))); err != nil || !r.expires.noCache {
		t.Fatalf("%v %+v", err, r)
	}
	if r, err = parseResponse([]byte(found("NO-EXPIRATION", "sip:a@h"))); err != nil || !r.expires.noExpiry {
		t.Fatalf("%v %+v", err, r)
	}
	// the first mapping is the answer
	two := strings.Replace(found("NO-CACHE", "sip:a@h"), "<path>", `<mapping expires="NO-CACHE"><uri>sip:b@h</uri></mapping><path>`, 1)
	if r, err = parseResponse([]byte(two)); err != nil || len(r.uris) != 1 || r.uris[0] != "sip:a@h" {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestParseResponseFailures(t *testing.T) {
	errorsDoc := func(kind string) string {
		return `<errors ` + lostNSAttr + ` source="s"><` + kind + ` message="x"/></errors>`
	}
	for name, c := range map[string]struct {
		in   string
		want error
	}{
		"redirect":        {`<redirect ` + lostNSAttr + ` target="evil.example.com" source="s"/>`, errRedirect},
		"notFound":        {errorsDoc("notFound"), errRejected},
		"locationInvalid": {errorsDoc("locationInvalid"), errRejected},
		"internalError":   {errorsDoc("internalError"), errServer},
		"serverTimeout":   {errorsDoc("serverTimeout"), errServer},
		"unknown error":   {errorsDoc("whatever"), errServer},
		"doctype":         {`<!DOCTYPE a>` + found("NO-CACHE"), errMalformed},
		"no mapping":      {`<findServiceResponse ` + lostNSAttr + `/>`, errMalformed},
		"wrong ns":        {strings.Replace(found("NO-CACHE"), "urn:ietf:params:xml:ns:lost1", "urn:x", 1), errMalformed},
		"wrong root":      {`<listServicesResponse ` + lostNSAttr + `/>`, errMalformed},
		"no expires":      {strings.Replace(found("NO-CACHE"), `expires="NO-CACHE"`, "", 1), errMalformed},
		"bad expires":     {found("tomorrow"), errMalformed},
		"many uris":       {found("NO-CACHE", strings.Split(strings.Repeat("sip:a@h ", 40), " ")[:40]...), errMalformed},
		"long uri":        {found("NO-CACHE", "sip:"+strings.Repeat("a", 2000)+"@h"), errMalformed},
		"garbage":         {"<html>", errMalformed},
		"huge":            {found("NO-CACHE") + "<!--" + strings.Repeat("x", 100_000) + "-->", errMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseResponse([]byte(c.in))
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

func TestNormalizeURI(t *testing.T) {
	same := [][2]string{
		{"SIP:911@PSAP.Example.COM", "sip:911@psap.example.com"},
		{"sip:911@psap.example.com;Transport=TCP;lr", "sip:911@psap.example.com;lr;transport=tcp"},
		{"sip:a%2fb@h", "sip:a%2Fb@h"},
		{"sip:911@[2001:DB8:0:0::1]:5061", "sip:911@[2001:db8::1]:5061"},
		{"sip:h.example.com.", "sip:h.example.com"},
		{"TEL:+1-911", "tel:+1-911"},
	}
	for _, p := range same {
		a, err1 := NormalizeURI(p[0])
		b, err2 := NormalizeURI(p[1])
		if err1 != nil || err2 != nil || a != b {
			t.Errorf("%q and %q: %q %q %v %v", p[0], p[1], a, b, err1, err2)
		}
	}
	differ := [][2]string{
		{"sip:A@h", "sip:a@h"},
		{"sip:a@h", "sips:a@h"},
		{"sip:a@h", "sip:a@h:5060"},
		{"sip:a@h", "sip:a@h;transport=tcp"},
		{"sip:a@h", "sip:h"},
		{"sip:a%61@h", "sip:aa@h"},
	}
	for _, p := range differ {
		a, err1 := NormalizeURI(p[0])
		b, err2 := NormalizeURI(p[1])
		if err1 != nil || err2 != nil || a == b {
			t.Errorf("%q and %q: %q %q %v %v", p[0], p[1], a, b, err1, err2)
		}
	}
	for _, s := range []string{"", "sip:", "sip:@h", "http://h", "sip:a@h?Route=x", "sip:a@h b", "sip:a@h\r\nx", "sip:a@b@h", "sip:a@h:99999",
		"sip:a@h:x", "sip:a@[::1", "sip:a@h_<", "sip:a@h;;", strings.Repeat("sip:a", 200)} {
		if n, err := NormalizeURI(s); err == nil {
			t.Errorf("%q accepted as %q", s, n)
		}
	}
}
