// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

const nsDecls = `xmlns="urn:ietf:params:xml:ns:pidf" xmlns:dm="urn:ietf:params:xml:ns:pidf:data-model" ` +
	`xmlns:gp="urn:ietf:params:xml:ns:pidf:geopriv10" xmlns:gml="http://www.opengis.net/gml" ` +
	`xmlns:gs="http://www.opengis.net/pidflo/1.0" xmlns:ca="urn:ietf:params:xml:ns:pidf:geopriv10:civicAddr"`

func geopriv(info string) string {
	return `<gp:geopriv><gp:location-info>` + info + `</gp:location-info><gp:usage-rules/></gp:geopriv>`
}

func pidf(info string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?><presence ` + nsDecls + ` entity="pres:a@example.com"><dm:device id="d">` +
		geopriv(info) + `</dm:device></presence>`)
}

const (
	point2D = `<gml:Point srsName="urn:ogc:def:crs:EPSG::4326"><gml:pos>42.47 -91.89</gml:pos></gml:Point>`
	civic   = `<ca:civicAddress><ca:country>US</ca:country><ca:A1>IA</ca:A1><ca:HNO>2901</ca:HNO></ca:civicAddress>`
	metres  = `uom="urn:ogc:def:uom:EPSG::9001"`
	degrees = `uom="urn:ogc:def:uom:EPSG::9102"`
	srs2    = `srsName="urn:ogc:def:crs:EPSG::4326"`
	srs3    = `srsName="urn:ogc:def:crs:EPSG::4979"`
)

func TestParsePIDFLOShapes(t *testing.T) {
	ring := `<gml:exterior><gml:LinearRing><gml:pos>42 -91</gml:pos><gml:pos>43 -91</gml:pos><gml:pos>43 -90</gml:pos><gml:pos>42 -91</gml:pos></gml:LinearRing></gml:exterior>`
	cases := map[string]struct{ in, profile, want string }{
		"point":  {point2D, "geodetic-2d", "<gml:pos>42.47 -91.89</gml:pos>"},
		"circle": {`<gs:Circle ` + srs2 + `><gml:pos>42.4 -91.8</gml:pos><gs:radius ` + metres + `>850</gs:radius></gs:Circle>`, "geodetic-2d", ">850</gs:radius>"},
		"ellipse": {`<gs:Ellipse ` + srs2 + `><gml:pos>42 -91</gml:pos><gs:semiMajorAxis ` + metres + `>100</gs:semiMajorAxis><gs:semiMinorAxis ` + metres +
			`>50</gs:semiMinorAxis><gs:orientation ` + degrees + `>30</gs:orientation></gs:Ellipse>`, "geodetic-2d", "<gs:Ellipse"},
		"arcband": {`<gs:ArcBand ` + srs2 + `><gml:pos>42 -91</gml:pos><gs:innerRadius ` + metres + `>10</gs:innerRadius><gs:outerRadius ` + metres +
			`>50</gs:outerRadius><gs:startAngle ` + degrees + `>0</gs:startAngle><gs:openingAngle ` + degrees + `>90</gs:openingAngle></gs:ArcBand>`, "geodetic-2d", "<gs:ArcBand"},
		"polygon": {`<gml:Polygon ` + srs2 + `>` + ring + `</gml:Polygon>`, "geodetic-2d", "<gml:Polygon"},
		"posList": {`<gml:Polygon ` + srs2 + `><gml:exterior><gml:LinearRing><gml:posList>42 -91 43 -91 43 -90 42 -91</gml:posList></gml:LinearRing></gml:exterior></gml:Polygon>`,
			"geodetic-2d", "<gml:pos>43 -90</gml:pos>"},
		"sphere becomes circle": {`<gs:Sphere ` + srs3 + `><gml:pos>42 -91 250</gml:pos><gs:radius ` + metres + `>20</gs:radius></gs:Sphere>`, "geodetic-2d", "<gml:pos>42 -91</gml:pos>"},
		"3d point":              {`<gml:Point ` + srs3 + `><gml:pos>42 -91 250</gml:pos></gml:Point>`, "geodetic-2d", "EPSG::4326"},
		"prism": {`<gs:Prism ` + srs3 + `><gs:base><gml:Polygon><gml:exterior><gml:LinearRing><gml:posList>42 -91 5 43 -91 5 43 -90 5 42 -91 5</gml:posList></gml:LinearRing></gml:exterior></gml:Polygon></gs:base>` +
			`<gs:height ` + metres + `>3</gs:height></gs:Prism>`, "geodetic-2d", "<gml:Polygon"},
		"civic": {civic, "civic", "<ca:HNO>2901</ca:HNO>"},
		"civic nena extension": {`<ca:civicAddress xmlns:n="urn:nena:xml:ns:pidf:nenaCivicAddr2"><ca:country>US</ca:country><n:SITE>A &amp; B</n:SITE></ca:civicAddress>`,
			"civic", "A &amp; B</"},
		"area then civic floor takes the first": {point2D + civic, "geodetic-2d", "42.47"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			l, err := ParsePIDFLO(pidf(c.in))
			if err != nil {
				t.Fatal(err)
			}
			if l.Profile() != c.profile || !strings.Contains(l.xml, c.want) {
				t.Fatalf("profile %q xml %q", l.Profile(), l.xml)
			}
		})
	}
}

// RFC 5491 rule 8: device, then tuple, then person.
func TestParsePIDFLOPriority(t *testing.T) {
	at := func(lat string) string {
		return geopriv(`<gml:Point ` + srs2 + `><gml:pos>` + lat + ` 1</gml:pos></gml:Point>`)
	}
	doc := `<presence ` + nsDecls + `><dm:person id="p">` + at("1") + `</dm:person><tuple id="t"><status>` + at("2") +
		`</status></tuple><dm:device id="d">` + at("3") + `</dm:device></presence>`
	l, err := ParsePIDFLO([]byte(doc))
	if err != nil || !strings.Contains(l.xml, "<gml:pos>3 1</gml:pos>") {
		t.Fatalf("%v %q", err, l.xml)
	}
}

func TestParsePIDFLORefuses(t *testing.T) {
	big := strings.Repeat("<gml:pos>1 1</gml:pos>", 600)
	cases := map[string][]byte{
		"doctype":      []byte(`<?xml version="1.0"?><!DOCTYPE presence [<!ENTITY a "b">]><presence ` + nsDecls + `/>`),
		"depth":        []byte(strings.Repeat("<a>", 60) + strings.Repeat("</a>", 60)),
		"elements":     pidf(strings.Repeat("<x/>", 3000)),
		"size":         pidf(point2D + "<!--" + strings.Repeat("x", 70000) + "-->"),
		"not utf8":     pidf(`<ca:civicAddress><ca:A1>` + "\xff\xfe" + `</ca:A1></ca:civicAddress>`),
		"latin1":       []byte(`<?xml version="1.0" encoding="ISO-8859-1"?><presence ` + nsDecls + `/>`),
		"no location":  pidf(""),
		"empty":        nil,
		"two roots":    append(pidf(point2D), []byte("<a/>")...),
		"not presence": []byte(`<a>` + geopriv(point2D) + `</a>`),
		"latitude":     pidf(`<gml:Point ` + srs2 + `><gml:pos>91 0</gml:pos></gml:Point>`),
		"nan":          pidf(`<gml:Point ` + srs2 + `><gml:pos>NaN 0</gml:pos></gml:Point>`),
		"hex float":    pidf(`<gml:Point ` + srs2 + `><gml:pos>0x1p2 0</gml:pos></gml:Point>`),
		"srs":          pidf(`<gml:Point srsName="urn:ogc:def:crs:EPSG::3857"><gml:pos>1 1</gml:pos></gml:Point>`),
		"radius unit":  pidf(`<gs:Circle ` + srs2 + `><gml:pos>1 1</gml:pos><gs:radius uom="feet">5</gs:radius></gs:Circle>`),
		"no radius":    pidf(`<gs:Circle ` + srs2 + `><gml:pos>1 1</gml:pos></gs:Circle>`),
		"vertices":     pidf(`<gml:Polygon ` + srs2 + `><gml:exterior><gml:LinearRing>` + big + `</gml:LinearRing></gml:exterior></gml:Polygon>`),
		"empty civic":  pidf(`<ca:civicAddress/>`),
		"nested civic": pidf(`<ca:civicAddress><ca:A1><ca:A2>x</ca:A2></ca:A1></ca:civicAddress>`),
		"control char": pidf(`<ca:civicAddress><ca:A1>a&#10;b</ca:A1></ca:civicAddress>`),
		"foreign ns":   pidf(`<civicAddress xmlns="urn:x"><A1>IA</A1></civicAddress>`),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			l, err := ParsePIDFLO(in)
			if err == nil {
				t.Fatalf("accepted: %q", l.xml)
			}
		})
	}
}

func TestParseErrorsCarryNoLocation(t *testing.T) {
	_, err := ParsePIDFLO(pidf(`<gml:Point ` + srs2 + `><gml:pos>97.123456 -91.89</gml:pos></gml:Point>`))
	if err == nil || strings.Contains(err.Error(), "97.123456") {
		t.Fatalf("%v", err)
	}
}

func TestLocationNeverPrints(t *testing.T) {
	l, err := ParsePIDFLO(pidf(civic))
	if err != nil {
		t.Fatal(err)
	}
	m := Message{Body: pidf(civic), Geolocation: []string{"<geo:42.5,-91.5>"}}
	e := Extraction{Location: &l}
	for _, v := range []any{l, &l, m, &m, e, Query{Message: m}} {
		for _, f := range []string{"%v", "%+v", "%#v", "%s"} {
			if s := fmt.Sprintf(f, v); strings.Contains(s, "2901") || strings.Contains(s, "42.5") || strings.Contains(s, "50 82") {
				t.Errorf("%s of %T prints location: %s", f, v, s)
			}
		}
	}
}

func multipartBody(parts ...[3]string) (string, []byte) {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString("--bnd\r\nContent-Type: " + p[0] + "\r\n")
		if p[1] != "" {
			b.WriteString("Content-ID: <" + p[1] + ">\r\n")
		}
		b.WriteString("\r\n" + p[2] + "\r\n")
	}
	b.WriteString("--bnd--\r\n")
	return "multipart/mixed; boundary=bnd", []byte(b.String())
}

func pointAt(lat string) string {
	return string(pidf(`<gml:Point ` + srs2 + `><gml:pos>` + lat + ` 1</gml:pos></gml:Point>`))
}

func TestExtract(t *testing.T) {
	ct, body := multipartBody([3]string{"application/sdp", "", "v=0"}, [3]string{"application/pidf+xml", "other@x", pointAt("11")},
		[3]string{"application/pidf+xml", "mine@x", pointAt("22")})
	nestedCT, nested := multipartBody([3]string{"application/pidf+xml", "n@x", pointAt("33")})
	outerCT := "multipart/mixed; boundary=out"
	outer := []byte("--out\r\nContent-Type: " + nestedCT + "\r\n\r\n" + string(nested) + "\r\n--out--\r\n")
	cases := map[string]struct {
		m    Message
		want string
	}{
		"cid wins":                {Message{Geolocation: []string{"<cid:mine@x>"}, ContentType: ct, Body: body}, "22 1"},
		"cid percent encoded":     {Message{Geolocation: []string{"<cid:mine%40x>"}, ContentType: ct, Body: body}, "22 1"},
		"cid before geo":          {Message{Geolocation: []string{"<geo:5,5>, <cid:mine@x>"}, ContentType: ct, Body: body}, "22 1"},
		"unmatched cid, any part": {Message{Geolocation: []string{"<cid:none@x>"}, ContentType: ct, Body: body}, "11 1"},
		"no header, any part":     {Message{ContentType: ct, Body: body}, "11 1"},
		"single part body":        {Message{ContentType: "application/pidf+xml", Body: []byte(pointAt("44"))}, "44 1"},
		"single part cid":         {Message{Geolocation: []string{"<cid:s@x>"}, ContentID: "<s@x>", ContentType: "application/pidf+xml", Body: []byte(pointAt("44"))}, "44 1"},
		"nested multipart":        {Message{ContentType: outerCT, Body: outer}, "33 1"},
		"part before geo":         {Message{Geolocation: []string{"<geo:5,5>"}, ContentType: ct, Body: body}, "11 1"},
		"geo uri":                 {Message{Geolocation: []string{"<geo:42.5,-91.5>;inserted-by=x"}}, "42.5 -91.5"},
		"geo with altitude":       {Message{Geolocation: []string{"<geo:42.5,-91.5,100;crs=wgs84>"}}, "42.5 -91.5<"},
		"geo uncertainty":         {Message{Geolocation: []string{"<geo:42.5,-91.5;u=35>"}}, ">35</gs:radius>"},
		"bad part falls to geo":   {Message{Geolocation: []string{"<geo:7,7>"}, ContentType: "application/pidf+xml", Body: []byte("<junk")}, "7 7"},
		"routing yes":             {Message{Geolocation: []string{"<geo:8,8>"}, GeolocationRouting: "yes"}, "8 8"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e, err := Extract(c.m)
			if err != nil || e.Location == nil {
				t.Fatalf("%v", err)
			}
			if !strings.Contains(e.Location.xml, c.want) {
				t.Fatalf("%q", e.Location.xml)
			}
		})
	}
}

func TestExtractReferences(t *testing.T) {
	e, err := Extract(Message{Geolocation: []string{"<https://lis.example.com/a,b>;x=1, <sip:u@lis.example.com>", "<pres:u@example.com>,<http://lis.example.com/c>"}})
	if err != nil || e.Location != nil {
		t.Fatal(err)
	}
	want := []string{"https://lis.example.com/a,b", "sip:u@lis.example.com", "http://lis.example.com/c"}
	if strings.Join(e.References, " ") != strings.Join(want, " ") {
		t.Fatalf("%q", e.References)
	}
}

func TestExtractFailures(t *testing.T) {
	for name, c := range map[string]struct {
		m    Message
		want error
	}{
		"nothing":          {Message{}, nil},
		"routing no":       {Message{Geolocation: []string{"<geo:1,1>"}, GeolocationRouting: "No"}, ErrRoutingNotAllowed},
		"bad geo":          {Message{Geolocation: []string{"<geo:99,1>"}}, ErrBadLocation},
		"geo other crs":    {Message{Geolocation: []string{"<geo:1,1;crs=nad27>"}}, ErrBadLocation},
		"bad pidf":         {Message{ContentType: "application/pidf+xml", Body: []byte("<!DOCTYPE a><a/>")}, ErrBadLocation},
		"huge body":        {Message{ContentType: "application/pidf+xml", Body: make([]byte, 200_000)}, ErrBadLocation},
		"bad multipart":    {Message{ContentType: "multipart/mixed", Body: []byte("x")}, nil},
		"huge geolocation": {Message{Geolocation: []string{"<geo:1,1>" + strings.Repeat(" ", 10000)}}, ErrBadLocation},
	} {
		t.Run(name, func(t *testing.T) {
			e, err := Extract(c.m)
			if !errors.Is(err, c.want) || e.Location != nil {
				t.Fatalf("%v %v", e.Location != nil, err)
			}
		})
	}
}
