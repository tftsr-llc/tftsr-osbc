// SPDX-License-Identifier: AGPL-3.0-only

package main

// PIDF-LO bodies of the lab LoST test (docs/LOST.md, "Lab runs"): the location documents of the call generator's HELD built-in data (tftsr-callgen,
// server/internal/held/builtin.json: 3195550101 Independence, 3195550104 Jesup, 3195550106 Winthrop, 3195550103-1 a circle, 3195550108 Lamont). A civic
// one is the built-in document with its Point taken out, a geodetic one with its civic address taken out, so that the profile of the query is certain
// (the SBC takes the first location element of a document).
var labPIDF = map[string]string{
	"civic-independence": `<?xml version="1.0" encoding="UTF-8"?>
<presence xmlns="urn:ietf:params:xml:ns:pidf"
          xmlns:gp="urn:ietf:params:xml:ns:pidf:geopriv10"
          xmlns:gml="http://www.opengis.net/gml"
          xmlns:gs="http://www.opengis.net/pidflo/1.0"
          xmlns:cl="urn:ietf:params:xml:ns:pidf:geopriv10:civicAddr"
          xmlns:dm="urn:ietf:params:xml:ns:pidf:data-model"
          entity="pres:3195550101@lis.buchanan-ia.example.org">
  <dm:device id="callgen-buchanan-0101">
    <gp:geopriv>
      <gp:location-info>
        <cl:civicAddress>
          <cl:country>US</cl:country>
          <cl:A1>IA</cl:A1>
          <cl:A2>Buchanan</cl:A2>
          <cl:A3>Independence</cl:A3>
          <cl:RD>5th</cl:RD>
          <cl:STS>Ave</cl:STS>
          <cl:POD>NE</cl:POD>
          <cl:HNO>210</cl:HNO>
          <cl:PC>50644</cl:PC>
        </cl:civicAddress>
      </gp:location-info>
      <gp:usage-rules/>
      <gp:method>DHCP</gp:method>
    </gp:geopriv>
    <dm:timestamp>2026-11-09T10:15:00Z</dm:timestamp>
  </dm:device>
</presence>`,
	"civic-jesup": `<?xml version="1.0" encoding="UTF-8"?>
<presence xmlns="urn:ietf:params:xml:ns:pidf"
          xmlns:gp="urn:ietf:params:xml:ns:pidf:geopriv10"
          xmlns:gml="http://www.opengis.net/gml"
          xmlns:gs="http://www.opengis.net/pidflo/1.0"
          xmlns:cl="urn:ietf:params:xml:ns:pidf:geopriv10:civicAddr"
          xmlns:dm="urn:ietf:params:xml:ns:pidf:data-model"
          entity="pres:3195550104@lis.buchanan-ia.example.org">
  <dm:device id="callgen-buchanan-0104">
    <gp:geopriv>
      <gp:location-info>
        <cl:civicAddress>
          <cl:country>US</cl:country>
          <cl:A1>IA</cl:A1>
          <cl:A2>Buchanan</cl:A2>
          <cl:A3>Jesup</cl:A3>
          <cl:PRD>W</cl:PRD>
          <cl:RD>2nd</cl:RD>
          <cl:STS>St</cl:STS>
          <cl:HNO>300</cl:HNO>
          <cl:PC>50648</cl:PC>
        </cl:civicAddress>
      </gp:location-info>
      <gp:usage-rules/>
      <gp:method>DHCP</gp:method>
    </gp:geopriv>
    <dm:timestamp>2026-11-09T10:15:00Z</dm:timestamp>
  </dm:device>
</presence>`,
	"civic-winthrop": `<?xml version="1.0" encoding="UTF-8"?>
<presence xmlns="urn:ietf:params:xml:ns:pidf"
          xmlns:gp="urn:ietf:params:xml:ns:pidf:geopriv10"
          xmlns:gml="http://www.opengis.net/gml"
          xmlns:gs="http://www.opengis.net/pidflo/1.0"
          xmlns:cl="urn:ietf:params:xml:ns:pidf:geopriv10:civicAddr"
          xmlns:dm="urn:ietf:params:xml:ns:pidf:data-model"
          entity="pres:3195550106@lis.buchanan-ia.example.org">
  <dm:device id="callgen-buchanan-0106">
    <gp:geopriv>
      <gp:location-info>
        <cl:civicAddress>
          <cl:country>US</cl:country>
          <cl:A1>IA</cl:A1>
          <cl:A2>Buchanan</cl:A2>
          <cl:A3>Winthrop</cl:A3>
          <cl:RD>Main</cl:RD>
          <cl:STS>St</cl:STS>
          <cl:HNO>120</cl:HNO>
          <cl:PC>50682</cl:PC>
        </cl:civicAddress>
      </gp:location-info>
      <gp:usage-rules/>
      <gp:method>DHCP</gp:method>
    </gp:geopriv>
    <dm:timestamp>2026-11-09T10:15:00Z</dm:timestamp>
  </dm:device>
</presence>`,
	"geo-point": `<?xml version="1.0" encoding="UTF-8"?>
<presence xmlns="urn:ietf:params:xml:ns:pidf"
          xmlns:gp="urn:ietf:params:xml:ns:pidf:geopriv10"
          xmlns:gml="http://www.opengis.net/gml"
          xmlns:gs="http://www.opengis.net/pidflo/1.0"
          xmlns:cl="urn:ietf:params:xml:ns:pidf:geopriv10:civicAddr"
          xmlns:dm="urn:ietf:params:xml:ns:pidf:data-model"
          entity="pres:3195550101@lis.buchanan-ia.example.org">
  <dm:device id="callgen-buchanan-0101">
    <gp:geopriv>
      <gp:location-info>
        <gml:Point srsName="urn:ogc:def:crs:EPSG::4326">
          <gml:pos>42.4687 -91.8870</gml:pos>
        </gml:Point>
      </gp:location-info>
      <gp:usage-rules/>
      <gp:method>DHCP</gp:method>
    </gp:geopriv>
    <dm:timestamp>2026-11-09T10:15:00Z</dm:timestamp>
  </dm:device>
</presence>`,
	"geo-circle": `<?xml version="1.0" encoding="UTF-8"?>
<presence xmlns="urn:ietf:params:xml:ns:pidf"
          xmlns:gp="urn:ietf:params:xml:ns:pidf:geopriv10"
          xmlns:gml="http://www.opengis.net/gml"
          xmlns:gs="http://www.opengis.net/pidflo/1.0"
          xmlns:cl="urn:ietf:params:xml:ns:pidf:geopriv10:civicAddr"
          xmlns:dm="urn:ietf:params:xml:ns:pidf:data-model"
          entity="pres:3195550103@lis.buchanan-ia.example.org">
  <dm:device id="callgen-buchanan-0103">
    <gp:geopriv>
      <gp:location-info>
        <gs:Circle srsName="urn:ogc:def:crs:EPSG::4326">
          <gml:pos>42.4678 -91.8891</gml:pos>
          <gs:radius uom="urn:ogc:def:uom:EPSG::9001">1500</gs:radius>
        </gs:Circle>
      </gp:location-info>
      <gp:usage-rules/>
      <gp:method>Cell</gp:method>
    </gp:geopriv>
    <dm:timestamp>2026-11-09T10:15:00Z</dm:timestamp>
  </dm:device>
</presence>`,
	"geo-lamont": `<?xml version="1.0" encoding="UTF-8"?>
<presence xmlns="urn:ietf:params:xml:ns:pidf"
          xmlns:gp="urn:ietf:params:xml:ns:pidf:geopriv10"
          xmlns:gml="http://www.opengis.net/gml"
          xmlns:gs="http://www.opengis.net/pidflo/1.0"
          xmlns:cl="urn:ietf:params:xml:ns:pidf:geopriv10:civicAddr"
          xmlns:dm="urn:ietf:params:xml:ns:pidf:data-model"
          entity="pres:3195550108@lis.buchanan-ia.example.org">
  <dm:device id="callgen-buchanan-0108">
    <gp:geopriv>
      <gp:location-info>
        <gml:Point srsName="urn:ogc:def:crs:EPSG::4326">
          <gml:pos>42.6039 -91.6460</gml:pos>
        </gml:Point>
      </gp:location-info>
      <gp:usage-rules/>
      <gp:method>DHCP</gp:method>
    </gp:geopriv>
    <dm:timestamp>2026-11-09T10:15:00Z</dm:timestamp>
  </dm:device>
</presence>`,
}
