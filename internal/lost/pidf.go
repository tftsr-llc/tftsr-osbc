// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

const (
	nsPIDF      = "urn:ietf:params:xml:ns:pidf"
	nsDataModel = "urn:ietf:params:xml:ns:pidf:data-model"
	nsGeopriv   = "urn:ietf:params:xml:ns:pidf:geopriv10"
	nsCivic     = "urn:ietf:params:xml:ns:pidf:geopriv10:civicAddr"
	nsCivicOld  = "urn:ietf:params:xml:ns:pidf:geopriv10:civicLoc" // RFC 4119, replaced by RFC 5139
	nsGML       = "http://www.opengis.net/gml"
	nsShapes    = "http://www.opengis.net/pidflo/1.0"

	srs2D      = "urn:ogc:def:crs:EPSG::4326"
	uomMetres  = "urn:ogc:def:uom:EPSG::9001"
	uomDegrees = "urn:ogc:def:uom:EPSG::9102"
	uomRadians = "urn:ogc:def:uom:EPSG::9101"

	profileGeodetic = "geodetic-2d"
	profileCivic    = "civic"

	maxVertices   = 500
	maxLength     = 2e7 // metres
	maxCivic      = 64
	maxCivicValue = 256
)

// the shapes of the geoshape namespace (RFC 5491)
var shapes = []string{"Circle", "Ellipse", "ArcBand", "Sphere", "Ellipsoid", "Prism"}

var (
	errNoLocation  = errors.New("document holds no supported location")
	errBadShape    = errors.New("invalid geodetic location")
	errBadCivic    = errors.New("invalid civic address")
	errNotPresence = errors.New("document is not a PIDF presence")

	numberRe = regexp.MustCompile(`^[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]{1,3})?$`)
	// not "EPSG:4326": legacy GML written that way usually means longitude first
	srsRe  = regexp.MustCompile(`^(urn:ogc:def:crs:EPSG::|http://www\.opengis\.net/def/crs/EPSG/0/)(4326|4979)$`)
	nameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,63}$`)
)

// ParsePIDFLO reads the location of a PIDF-LO document (RFC 4119, RFC 5139, RFC 5491): of several, the first of a device, else of a
// tuple, else of a person (RFC 5491 rule 8), and inside one location-info the first (rule 7). The three dimensional shapes are reduced
// to their footprint, which is what the geodetic-2d profile carries.
func ParsePIDFLO(b []byte) (Location, error) {
	root, err := parseXML(b)
	if err != nil {
		return Location{}, err
	}
	if !root.is(nsPIDF, "presence") {
		return Location{}, errNotPresence
	}
	holders := root.childrenNamed(nsDataModel, "device")
	for _, t := range root.childrenNamed(nsPIDF, "tuple") {
		if s := t.child(nsPIDF, "status"); s != nil {
			holders = append(holders, s)
		}
	}
	holders = append(holders, root.childrenNamed(nsDataModel, "person")...)
	for _, h := range holders {
		for _, g := range h.childrenNamed(nsGeopriv, "geopriv") {
			for _, info := range g.childrenNamed(nsGeopriv, "location-info") {
				for _, c := range info.children {
					switch {
					case c.is(nsCivic, "civicAddress"), c.is(nsCivicOld, "civicAddress"):
						return civicLocation(c)
					case c.is(nsGML, "Point"), c.is(nsGML, "Polygon"), c.name.Space == nsShapes && slices.Contains(shapes, c.name.Local):
						return shapeLocation(c)
					}
				}
			}
		}
	}
	return Location{}, errNoLocation
}

// civicLocation writes the address again from what was read, so that nothing else of the document reaches the query.
func civicLocation(c *node) (Location, error) {
	if len(c.children) == 0 || len(c.children) > maxCivic {
		return Location{}, errBadCivic
	}
	var b strings.Builder
	b.WriteString(`<ca:civicAddress xmlns:ca="` + nsCivic + `">`)
	for _, f := range c.children {
		v := f.value()
		if len(f.children) != 0 || len(v) > maxCivicValue || strings.ContainsFunc(v, unicode.IsControl) || !nameRe.MatchString(f.name.Local) {
			return Location{}, errBadCivic
		}
		tag, decl := "ca:"+f.name.Local, ""
		switch ns := f.name.Space; ns {
		case nsCivic, nsCivicOld:
		case "", "xmlns", "http://www.w3.org/XML/1998/namespace", "http://www.w3.org/2000/xmlns/":
			return Location{}, errBadCivic
		default: // an extension (RFC 6848)
			if len(ns) > maxCivicValue || strings.ContainsFunc(ns, unicode.IsControl) {
				return Location{}, errBadCivic
			}
			tag, decl = "x:"+f.name.Local, ` xmlns:x="`+escape(ns)+`"`
		}
		b.WriteString("<" + tag + decl + ">" + escape(v) + "</" + tag + ">")
	}
	b.WriteString("</ca:civicAddress>")
	return Location{profile: profileCivic, xml: b.String()}, nil
}

// number checks a decimal number within [lo, hi] and returns it as written: the query and the cache key carry the caller's digits.
func number(s string, lo, hi float64) (string, error) {
	if len(s) > 40 || !numberRe.MatchString(s) {
		return "", errBadShape
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < lo || v > hi {
		return "", errBadShape
	}
	return s, nil
}

// pos checks one position of dim numbers and returns its latitude and longitude.
func pos(f []string, dim int) (string, error) {
	if len(f) != dim {
		return "", errBadShape
	}
	lat, err := number(f[0], -90, 90)
	if err != nil {
		return "", err
	}
	lng, err := number(f[1], -180, 180)
	if err != nil {
		return "", err
	}
	if dim == 3 {
		if _, err := number(f[2], -1e7, 1e7); err != nil {
			return "", err
		}
	}
	return lat + " " + lng, nil
}

// dimension is the number of numbers of a position, 2 or 3, by the shape's srsName. RFC 5491 requires one: without it neither the axes
// nor their number are known. Whatever the shape's content says about either must agree.
func dimension(n *node) (int, error) {
	m := srsRe.FindStringSubmatch(n.attribute("srsName"))
	if m == nil {
		return 0, errBadShape
	}
	dim := 2
	if m[2] == "4979" {
		dim = 3
	}
	if !agrees(n, m[2], strconv.Itoa(dim)) {
		return 0, errBadShape
	}
	return dim, nil
}

// agrees says whether no element of the shape names another reference system or dimension.
func agrees(n *node, code, dim string) bool {
	if s := n.attribute("srsName"); s != "" {
		if m := srsRe.FindStringSubmatch(s); m == nil || m[2] != code {
			return false
		}
	}
	if d := n.attribute("srsDimension"); d != "" && d != dim {
		return false
	}
	return !slices.ContainsFunc(n.children, func(c *node) bool { return !agrees(c, code, dim) })
}

func centre(n *node, dim int) (string, error) {
	p := n.child(nsGML, "pos")
	if p == nil {
		return "", errBadShape
	}
	c, err := pos(strings.Fields(p.value()), dim)
	if err != nil {
		return "", err
	}
	return "<gml:pos>" + c + "</gml:pos>", nil
}

// measure writes a length (metres) or angle (degrees or radians) child of a shape.
func measure(n *node, name string) (string, error) {
	c := n.child(nsShapes, name)
	if c == nil {
		return "", errBadShape
	}
	angle := name == "orientation" || name == "startAngle" || name == "openingAngle"
	uom := c.attribute("uom")
	lo, hi := 0.0, float64(maxLength)
	switch {
	case !angle && (uom == "" || uom == uomMetres):
		uom = uomMetres
	case angle && (uom == "" || uom == uomDegrees):
		uom, lo, hi = uomDegrees, -360, 360
	case angle && uom == uomRadians:
		lo, hi = -6.2832, 6.2832
	default:
		return "", errBadShape
	}
	v, err := number(c.value(), lo, hi)
	if err != nil {
		return "", err
	}
	return "<gs:" + name + ` uom="` + uom + `">` + v + "</gs:" + name + ">", nil
}

func polygon(p *node, dim int) (string, error) {
	var ring *node
	if e := p.child(nsGML, "exterior"); e != nil {
		ring = e.child(nsGML, "LinearRing")
	}
	if ring == nil {
		return "", errBadShape
	}
	var positions [][]string
	for _, c := range ring.childrenNamed(nsGML, "pos") {
		positions = append(positions, strings.Fields(c.value()))
	}
	if l := ring.child(nsGML, "posList"); l != nil {
		f := strings.Fields(l.value())
		if len(f)%dim != 0 {
			return "", errBadShape
		}
		for i := 0; i < len(f); i += dim {
			positions = append(positions, f[i:i+dim])
		}
	}
	if len(positions) > maxVertices+1 {
		return "", errBadShape
	}
	out := make([]string, 0, len(positions)+1)
	for _, f := range positions {
		c, err := pos(f, dim)
		if err != nil {
			return "", err
		}
		out = append(out, c)
	}
	if len(out) > 1 && out[0] != out[len(out)-1] {
		out = append(out, out[0]) // a ring is closed (RFC 5491 section 5.1)
	}
	if len(out) < 4 || len(out) > maxVertices+1 {
		return "", errBadShape
	}
	return "<gml:exterior><gml:LinearRing><gml:pos>" + strings.Join(out, "</gml:pos><gml:pos>") + "</gml:pos></gml:LinearRing></gml:exterior>", nil
}

func shapeLocation(n *node) (Location, error) {
	dim, err := dimension(n)
	if err != nil {
		return Location{}, err
	}
	name, body := n.name.Local, ""
	// parts writes the centre and the named measures of a shape, in order.
	parts := func(measures ...string) error {
		if body, err = centre(n, dim); err != nil {
			return err
		}
		for _, m := range measures {
			v, err := measure(n, m)
			if err != nil {
				return err
			}
			body += v
		}
		return nil
	}
	switch {
	case n.is(nsGML, "Point"):
		err = parts()
	case n.is(nsGML, "Polygon"):
		body, err = polygon(n, dim)
	case name == "Circle", name == "Sphere":
		name, err = "Circle", parts("radius")
	case name == "Ellipse", name == "Ellipsoid":
		name, err = "Ellipse", parts("semiMajorAxis", "semiMinorAxis", "orientation")
	case name == "ArcBand":
		err = parts("innerRadius", "outerRadius", "startAngle", "openingAngle")
	case name == "Prism":
		name = "Polygon"
		var p *node
		if b := n.child(nsShapes, "base"); b != nil {
			p = b.child(nsGML, "Polygon")
		}
		if p == nil {
			return Location{}, errBadShape
		}
		body, err = polygon(p, dim)
	default:
		err = errNoLocation
	}
	if err != nil {
		return Location{}, err
	}
	return geodetic(name, body), nil
}

// geodetic wraps the checked content of a shape.
func geodetic(name, body string) Location {
	tag := "gs:" + name
	if name == "Point" || name == "Polygon" {
		tag = "gml:" + name
	}
	return Location{profile: profileGeodetic, xml: "<" + tag + ` xmlns:gml="` + nsGML + `" xmlns:gs="` + nsShapes + `" srsName="` + srs2D + `">` +
		body + "</" + tag + ">"}
}
