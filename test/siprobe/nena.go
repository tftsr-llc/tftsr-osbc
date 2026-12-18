// SPDX-License-Identifier: AGPL-3.0-only

package main

// The NENA preservation scenarios (docs/EMERGENCY.md, "What crosses the SBC unchanged"): an INVITE, replies, and in-dialog requests that carry
// the i3 headers and the multipart body parts, and a comparison of what the far side receives with what was sent. Headers are compared as the
// whole raw header line (name case, spacing, folding and the order of the lines of one name); a body is compared byte for byte except for
// the SDP part, which the SBC rewrites on purpose.

import (
	"fmt"
	"strings"
	"time"
)

// nenaRequestHeaders are the headers of an emergency INVITE as a NENA i3 caller (an ESInet) sends it. Several lines of one name, a list in one
// line, a folded line and a lower-case name are all here on purpose: each must cross as written.
var nenaRequestHeaders = []string{
	"Call-Info: <https://provider.example.com/providerinfo>;purpose=EmergencyCallData.ProviderInfo",
	"Call-Info: <cid:svc1@probe>;purpose=EmergencyCallData.ServiceInfo, <cid:dev1@probe>;purpose=EmergencyCallData.DeviceInfo",
	"Call-Info: <cid:sub1@probe>;purpose=EmergencyCallData.SubscriberInfo",
	"call-info: <urn:emergency:uid:callid:c0ffee:bcf.example.com>;purpose=emergency-CallId",
	"Call-Info: <urn:emergency:uid:incidentid:1234:esrp.example.com>;purpose=emergency-IncidentId",
	"Call-Info: <sip:ecrf.example.com>;purpose=emergency-ECRF, <https://x.example.com/p>;purpose=emergency-ProviderInfo,\r\n <https://x.example.com/s>;purpose=emergency-ServiceInfo",
	"Call-Info: <https://x.example.com/d>;purpose=emergency-DeviceInfo, <https://x.example.com/u>;purpose=emergency-SubscriberInfo",
	"Geolocation: <cid:loc1@probe>, <https://lis.example.com/held/abc123>;routing-allowed=yes",
	"Geolocation-Routing: yes",
	"P-Asserted-Identity: \"Caller One\" <sip:+15551230000@carrier.example.com>, <tel:+15551230000>",
	"History-Info: <sip:esrp1.example.com;lr?Reason=SIP%3Bcause%3D302>;index=1",
	"History-Info: <sip:psap.example.com>;index=1.1;foo=bar, <sip:psap2.example.com>;index=1.2",
	"Resource-Priority: esnet.1",
	"Priority: emergency",
	"Subject: 911 call",
	"Accept: application/sdp, application/pidf+xml, application/EmergencyCallData.ProviderInfo+xml",
	"Supported: geolocation, 100rel, timer",
}

// the names to compare; each is compared case-insensitively, as the whole list of its lines
var nenaRequestNames = []string{"Contact", "Call-Info", "Geolocation", "Geolocation-Routing", "P-Asserted-Identity", "History-Info", "Resource-Priority", "Priority", "Subject", "Accept", "Supported"}

// logicalHeaders returns the raw header entries of a message (a folded entry is one string, its CRLF kept), those whose name is name.
func logicalHeaders(m, name string) []string {
	head, _, _ := strings.Cut(m, "\r\n\r\n")
	var all []string
	for _, l := range strings.Split(head, "\r\n")[1:] {
		if (strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t")) && len(all) > 0 {
			all[len(all)-1] += "\r\n" + l
			continue
		}
		all = append(all, l)
	}
	var out []string
	for _, l := range all {
		if len(l) > len(name) && strings.EqualFold(l[:len(name)+1], name+":") {
			out = append(out, l)
		}
	}
	return out
}

// sameHeaders names the headers of names whose raw lines differ between sent and got ("none" when all are the same). A header the sender
// had and the receiver lacks is a difference; so is one the receiver has and the sender had not.
func sameHeaders(sent, got string, names []string) string {
	var bad []string
	for _, n := range names {
		a, b := logicalHeaders(sent, n), logicalHeaders(got, n)
		if strings.Join(a, "\n") != strings.Join(b, "\n") {
			bad = append(bad, n)
		}
	}
	if len(bad) == 0 {
		return "none"
	}
	return strings.Join(bad, "+")
}

func bodyOf(m string) string { _, b, _ := strings.Cut(m, "\r\n\r\n"); return b }

// nenaBody is the body of an emergency call: the SDP among a PIDF-LO and the EmergencyCallData parts. The shape is a list of flags joined by "+":
//
//	last     the SDP part is the last part (else the first)
//	quoted   a quoted boundary with characters a token may not have (a space, "=" and ":")
//	pre      a preamble before the first boundary
//	epi      an epilogue after the closing boundary
//	blank    a blank line after the closing boundary
//	leak     an epilogue that is an SDP connection line naming an address
//	cand     a text/plain part, beside the SDP, with an ICE candidate that names its host (no epilogue: the relay reads this body itself)
//	mdns     the same with an mDNS name
//	foldb64  the candidate part is base64 with the Content-Transfer-Encoding value folded onto the next line
//	gzip     the candidate part has a Content-Encoding header
//	xcte     the candidate part has an unknown Content-Transfer-Encoding
//	foldcolon, paren, dupcte  the same part with a fold between the name and the colon, a comment before the value, a repeated header (last one 7bit)
//	many     seventeen parts: sixteen plain ones, and the candidate part last (a reader that stops at 16 parts never reaches it)
//	note     a text/plain part of free text that only looks like an SDP line ("T=12:30:05 caller on floor 2.5")
//	retx     the trunk sends its 200 a second time, and the second copy is compared with the first
//	big      a PIDF-LO of about 20 KB (over the 8 KB the checks once could not read)
//
// "last" with all the others is the most awkward body the MIME rules allow. "first" is no flag at all.
func nenaBody(shape, sdpText string) (ct, body string) {
	has := func(f string) bool {
		for _, x := range strings.Split(shape, "+") {
			if x == f {
				return true
			}
		}
		return false
	}
	b := "nena-bnd-1"
	ct = "multipart/mixed;boundary=" + b
	pre, post := "", ""
	if has("quoted") {
		b = "nena bnd=1:x"
		ct = `multipart/mixed; boundary="` + b + `"`
	}
	if has("pre") {
		pre = "This is a multi-part message in MIME format.\r\n\r\n"
	}
	if has("epi") {
		post = "epilogue text that is not a part\r\n"
	}
	if has("blank") {
		post = "\r\n"
	}
	if has("leak") { // an epilogue that names an address as a media address: nothing rewrites it, so it must not cross
		post = "c=IN IP4 192.0.2.77\r\n"
	}
	part := func(hdrs, content string) string { return "--" + b + "\r\n" + hdrs + "\r\n" + content + "\r\n" }
	sdpPart := part("Content-Type: application/sdp\r\n", sdpText)
	// the contents use LF-only line ends, non-ASCII text, long lines and an IP address in an element: all of it must cross as it is
	pidf := part("Content-Type: application/pidf+xml\r\nContent-ID: <loc1@probe>\r\nContent-Disposition: render;handling=optional\r\n",
		"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<presence xmlns=\"urn:ietf:params:xml:ns:pidf\" xmlns:gp=\"urn:ietf:params:xml:ns:pidf:geopriv10\" xmlns:ca=\"urn:ietf:params:xml:ns:pidf:geopriv10:civicAddr\" entity=\"pres:caller@example.com\">\n"+
			"<tuple id=\"t1\"><status><gp:geopriv><gp:location-info><ca:civicAddress><ca:country>US</ca:country><ca:A1>Zürich</ca:A1><ca:NAM>Café \"Ü\" &amp; Sons</ca:NAM><ca:LOC>Floor 2, a=b, c=IN IP4 not-a-line</ca:LOC></ca:civicAddress></gp:location-info>"+
			"<gp:usage-rules><gp:retransmission-allowed>true</gp:retransmission-allowed></gp:usage-rules><gp:method>Wiremap</gp:method></gp:geopriv></status><contact>sip:psap@192.0.2.50</contact></tuple></presence>")
	prov := part("Content-Type: application/EmergencyCallData.ProviderInfo+xml\r\nContent-ID: <svc1@probe>\r\nContent-Disposition: by-reference;handling=optional\r\n",
		"<?xml version=\"1.0\"?>\r\n<pi:EmergencyCallData.ProviderInfo xmlns:pi=\"urn:ietf:params:xml:ns:EmergencyCallData:ProviderInfo\"><pi:DataProviderString>Provider X</pi:DataProviderString><pi:ProviderID>carrier.example.com</pi:ProviderID></pi:EmergencyCallData.ProviderInfo>")
	dev := part("Content-Type: application/EmergencyCallData.DeviceInfo+xml\r\nContent-ID: <dev1@probe>\r\nContent-Disposition: by-reference\r\n",
		"<dev:EmergencyCallData.DeviceInfo xmlns:dev=\"urn:ietf:params:xml:ns:EmergencyCallData:DeviceInfo\"><dev:DeviceClassification>cell</dev:DeviceClassification><dev:DeviceMfgr>Acme</dev:DeviceMfgr></dev:EmergencyCallData.DeviceInfo>")
	sub := part("Content-Type: application/EmergencyCallData.SubscriberInfo+xml\r\nContent-ID: <sub1@probe>\r\n",
		"<si:EmergencyCallData.SubscriberInfo xmlns:si=\"urn:ietf:params:xml:ns:EmergencyCallData:SubscriberInfo\" privacyRequested=\"false\"/>")
	cmt := part("Content-Type: application/EmergencyCallData.Comment+xml\r\nContent-ID: <cmt1@probe>\r\nContent-Disposition: by-reference\r\n",
		"<c:EmergencyCallData.Comment xmlns:c=\"urn:ietf:params:xml:ns:EmergencyCallData:Comment\"><c:Comment xml:lang=\"en\">caller is calling from a train</c:Comment></c:EmergencyCallData.Comment>")
	if has("big") {
		pidf = part("Content-Type: application/pidf+xml\r\nContent-ID: <loc1@probe>\r\n", "<presence entity=\"pres:caller@example.com\">\n"+strings.Repeat("<note>Tower B, floor 12, east wing, room 1204</note>\n", 380)+"</presence>")
	}
	if has("cand") || has("mdns") {
		host := "pbx1.corp.internal"
		if has("mdns") {
			host = "5f1d8a2e-3c4b-4d5e-8f60-123456789abc.local"
		}
		cmt += part("Content-Type: text/plain\r\n", "a=candidate:1 1 UDP 2130706431 "+host+" 40000 typ host\r\n")
	}
	if has("foldb64") || has("gzip") || has("xcte") || has("foldcolon") || has("paren") || has("dupcte") {
		h := "Content-Type: text/plain\r\nContent-Transfer-Encoding:\r\n\tbase64\r\n"
		switch {
		case has("foldcolon"):
			h = "Content-Type: text/plain\r\nContent-Transfer-Encoding\r\n\t: base64\r\n"
		case has("paren"):
			h = "Content-Type: text/plain\r\nContent-Transfer-Encoding: (x) base64\r\n"
		case has("dupcte"):
			h = "Content-Type: text/plain\r\nContent-Transfer-Encoding: x-uuencode\r\nContent-Transfer-Encoding: 7bit\r\n"
		}
		if has("many") {
			for i := 0; i < 16; i++ {
				cmt = part("Content-Type: text/plain\r\n", "x") + cmt
			}
		}
		if has("gzip") {
			h = "Content-Type: text/plain\r\nContent-Encoding: gzip\r\n"
		} else if has("xcte") {
			h = "Content-Type: text/plain\r\nContent-Transfer-Encoding: x-uuencode\r\n"
		}
		cmt += part(h, "YT1jYW5kaWRhdGU6MSAxIFVEUCAxIHBieDEuY29ycC5pbnRlcm5hbCA0MDAwMCB0eXAgaG9zdA==")
	}
	if has("note") {
		cmt += part("Content-Type: text/plain\r\n", "T=12:30:05 caller on floor 2.5\r\nP=4.2 stories\r\n")
	}
	data := pidf + prov + dev + sub + cmt
	if has("last") {
		return ct, pre + data + sdpPart + "--" + b + "--\r\n" + post
	}
	return ct, pre + sdpPart + data + "--" + b + "--\r\n" + post
}

// bodyKept reports whether got is want with the SDP text replaced by something (the rest, byte for byte, and the rewritten SDP part in its place).
func bodyKept(want, got, sdpText string) bool {
	pre, post, ok := strings.Cut(want, sdpText)
	return ok && len(got) > len(pre)+len(post) && strings.HasPrefix(got, pre) && strings.HasSuffix(got, post)
}

// withCT replaces a message's body and its Content-Type, and fixes Content-Length.
func withCT(msg, ct, body string) string {
	head, _, _ := strings.Cut(msg, "\r\n\r\n")
	var lines []string
	for _, l := range strings.Split(head, "\r\n") {
		low := strings.ToLower(l)
		if strings.HasPrefix(low, "content-type:") || strings.HasPrefix(low, "content-length:") {
			continue
		}
		lines = append(lines, l)
	}
	if ct != "" {
		lines = append(lines, "Content-Type: "+ct)
	}
	lines = append(lines, "Content-Length: 0")
	return fixLength(strings.Join(lines, "\r\n") + "\r\n\r\n" + body)
}

func withHeaderLines(msg string, lines ...string) string {
	for _, l := range lines {
		msg = addHeader(msg, l)
	}
	return msg
}

// nenaReplyHeaders are the headers a PSAP side puts on its replies.
var nenaReplyHeaders = []string{
	"Call-Info: <https://psap.example.com/si>;purpose=EmergencyCallData.ServiceInfo",
	"Call-Info: <cid:psapcmt@probe>;purpose=EmergencyCallData.Comment, <urn:emergency:uid:incidentid:1234:esrp.example.com>;purpose=emergency-IncidentId",
	"Geolocation: <cid:loc9@probe>;routing-allowed=no",
	"P-Asserted-Identity: <sip:psap@example.com>",
	"History-Info: <sip:psap@example.com>;index=1.1.1",
	"Resource-Priority: esnet.0",
}

// withoutContact is names without the Contact.
func withoutContact(names []string) []string {
	var out []string
	for _, n := range names {
		if n != "Contact" {
			out = append(out, n)
		}
	}
	return out
}

var nenaReplyNames = []string{"Contact", "Call-Info", "Geolocation", "P-Asserted-Identity", "History-Info", "Resource-Priority"}

// nenaCall runs one emergency call through the SBC and prints, for each message, whether the far side received what was sent: the INVITE (headers and
// body, shape "first"), a 180 with headers, a 200 (headers and a body in the other shape), a re-INVITE both ways, an INFO each way with a location
// body, and the trunk's BYE with its headers.
func (e *env) nenaCall(marker string) string {
	// "-hidden": the SBC hides the topology (docs/TOPOLOGY.md): the Contact is masked on purpose, and is the one header left out of the comparison
	hidden := strings.HasSuffix(marker, "-hidden")
	marker = strings.TrimSuffix(marker, "-hidden")
	id := "nena-" + marker
	rn := nenaReplyNames
	if hidden {
		rn = withoutContact(rn)
	}
	c := &call{id: id, fromTag: "f" + id, ip: e.ip, noSDP: true}
	out := []string{}
	add := func(k string, v any) { out = append(out, fmt.Sprintf("%s=%v", k, v)) }
	hdrs := append([]string(nil), nenaRequestHeaders...)
	switch marker {
	case "marked":
		// the emergency marker is the Resource-Priority and Priority already in the list: nothing to add
	case "plain":
		// a call that is not an emergency call carries the same headers: they cross all the same (the marker headers are plain headers then)
		hdrs = hdrs[:0]
		for _, h := range nenaRequestHeaders {
			if !strings.HasPrefix(h, "Resource-Priority") && !strings.HasPrefix(h, "Priority") {
				hdrs = append(hdrs, h)
			}
		}
	}
	names := nenaRequestNames
	if hidden {
		names = withoutContact(names)
	}
	if marker == "plain" {
		names = []string{"Call-Info", "Geolocation", "Geolocation-Routing", "P-Asserted-Identity", "History-Info", "Subject", "Accept", "Supported"}
	}
	ct, body := nenaBody("first", sdp(e.ip, 40000))
	inv := withCT(c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, strings.Join(hdrs, "\r\n")+"\r\n"), ct, body)
	e.caller.send(sbcPort, inv)
	got := e.trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("INVITE")))
	if got == "" {
		refusal := e.caller.recvMatching(3*time.Second, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 4") || strings.HasPrefix(m, "SIP/2.0 5") })
		return fmt.Sprintf("invite=none caller=%q", firstLine(refusal))
	}
	add("invite_headers", sameHeaders(inv, got, names))
	add("invite_body", bodyKept(body, bodyOf(got), sdp(e.ip, 40000)))
	add("invite_anchored", e.anchored("\r\n\r\n"+bodyOf(got)))
	add("invite_ct", len(logicalHeaders(got, "Content-Type")) == 1 && logicalHeaders(got, "Content-Type")[0] == "Content-Type: "+ct)
	add("invite_cl", strings.Join(headers(got, "Content-Length"), "") == fmt.Sprint(len(bodyOf(got))))

	// a 180 with headers
	r := e.trunkMsg(got, "180 Ringing", "tt"+id, nenaReplyHeaders, "", "")
	ringing := e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("180")))
	add("180_headers", sameHeaders(r, ringing, rn))

	// the 200 with the SDP last in a quoted boundary and a preamble
	ct2, body2 := nenaBody("last", sdp("TRUNKIP", 41000))
	body2 = strings.ReplaceAll(body2, "TRUNKIP", e.ip)
	r = e.trunkMsg(got, "200 OK", "tt"+id, nenaReplyHeaders, ct2, body2)
	ok200 := e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("200")))
	rrs := headers(ok200, "Record-Route")
	if ok200 == "" || len(rrs) == 0 {
		return strings.Join(out, " ") + " ok200=none"
	}
	add("200_headers", sameHeaders(r, ok200, rn))
	add("200_body", bodyKept(body2, bodyOf(ok200), sdp(e.ip, 41000)))
	add("200_anchored", e.anchored(ok200))
	add("200_ct", len(logicalHeaders(ok200, "Content-Type")) == 1 && logicalHeaders(ok200, "Content-Type")[0] == "Content-Type: "+ct2)
	rr := rrs[0]
	e.caller.send(sbcPort, c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "tt"+id, 1, []string{rr}, ""))
	if e.trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("ACK"))) == "" {
		return strings.Join(out, " ") + " ack=none"
	}

	// a re-INVITE from the caller with the headers and the body, and the trunk's 200 with its own
	ct3, body3 := nenaBody("last", sdp(e.ip, 40010))
	re := withCT(c.request("INVITE", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "tt"+id, 2, []string{rr}, strings.Join(hdrs, "\r\n")+"\r\n"), ct3, body3)
	e.caller.send(sbcPort, re)
	gre := e.trunk.recvMatching(3*time.Second, forCall(c.id, func(m string) bool { return strings.HasPrefix(m, "INVITE ") && strings.Contains(m, "CSeq: 2 INVITE") }))
	if gre == "" {
		return strings.Join(out, " ") + " reinvite=none"
	}
	add("reinvite_headers", sameHeaders(re, gre, names))
	add("reinvite_body", bodyKept(body3, bodyOf(gre), sdp(e.ip, 40010)))
	ct4, body4 := nenaBody("first", sdp("TRUNKIP", 41002))
	body4 = strings.ReplaceAll(body4, "TRUNKIP", e.ip)
	r = e.trunkMsg(gre, "200 OK", "tt"+id, nenaReplyHeaders, ct4, body4)
	reok := e.caller.recvMatching(3*time.Second, forCall(c.id, func(m string) bool { return isStatus("200")(m) && strings.Contains(m, "CSeq: 2 INVITE") }))
	add("reinvite_200_headers", sameHeaders(r, reok, rn))
	add("reinvite_200_body", bodyKept(body4, bodyOf(reok), sdp(e.ip, 41002)))
	e.caller.send(sbcPort, c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "tt"+id, 2, []string{rr}, ""))
	e.trunk.recvMatching(2*time.Second, forCall(c.id, isRequest("ACK")))

	// an INFO each way with a location body (a PIDF-LO and an EmergencyCallData part, no SDP): the body crosses whole
	infoCT, infoBody := "multipart/mixed;boundary=ib1", "--ib1\r\nContent-Type: application/pidf+xml\r\nContent-ID: <loc2@probe>\r\n\r\n<presence entity=\"pres:caller@example.com\"><tuple id=\"t2\"/></presence>\r\n--ib1\r\nContent-Type: application/EmergencyCallData.DeviceInfo+xml\r\nContent-ID: <dev2@probe>\r\n\r\n<dev:x xmlns:dev=\"urn:x\"/>\r\n--ib1--\r\n"
	info := withCT(c.request("INFO", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "tt"+id, 3, []string{rr}, strings.Join(hdrs[:8], "\r\n")+"\r\nInfo-Package: x-nena-loc\r\n"), infoCT, infoBody)
	e.caller.send(sbcPort, info)
	ginfo := e.trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("INFO")))
	if ginfo == "" {
		add("info", "none")
	} else {
		add("info_headers", sameHeaders(info, ginfo, []string{"Call-Info", "Geolocation", "Geolocation-Routing", "Info-Package"}))
		add("info_body", bodyOf(ginfo) == infoBody)
		add("info_ct", strings.Contains(ginfo, "Content-Type: "+infoCT+"\r\n"))
		r = e.trunkMsg(ginfo, "200 OK", "", nenaReplyHeaders[:3], "", "")
		rinfo := e.caller.recvMatching(3*time.Second, forCall(c.id, func(m string) bool { return isStatus("200")(m) && strings.Contains(m, "CSeq: 3 INFO") }))
		add("info_200_headers", sameHeaders(r, rinfo, rn))
	}
	// the trunk's INFO to the caller (a location update from the PSAP side)
	tinfo := fmt.Sprintf("INFO sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKtrunkinfo%s\r\nMax-Forwards: 70\r\nRoute: %s\r\n"+
		"From: <sip:callee@%s>;tag=tt%s\r\nTo: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: 51 INFO\r\nContact: <sip:trunk@%s:%d>\r\nInfo-Package: x-nena-loc\r\nContent-Length: 0\r\n\r\n",
		e.ip, callerPort, e.ip, trunkPort, id, rr, e.ip, id, e.ip, c.fromTag, c.id, e.ip, trunkPort)
	tinfo = withCT(withHeaderLines(tinfo, nenaReplyHeaders...), infoCT, infoBody)
	e.trunk.send(sbcPort, tinfo)
	gt := e.caller.recvMatching(3*time.Second, forCall(c.id, isRequest("INFO")))
	if gt == "" {
		add("trunk_info", "none")
	} else {
		add("trunk_info_headers", sameHeaders(tinfo, gt, append([]string{"Info-Package"}, rn...)))
		add("trunk_info_body", bodyOf(gt) == infoBody)
		e.caller.send(sbcPort, fixLength(strings.ReplaceAll(reply(gt, "200 OK", "", false), "TRUNKIP", e.ip)))
		e.trunk.recvMatching(3*time.Second, isStatus("200"))
	}

	// the trunk's BYE with its headers
	bye := fmt.Sprintf("BYE sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKtrunkbye%s\r\nMax-Forwards: 70\r\nRoute: %s\r\n"+
		"From: <sip:callee@%s>;tag=tt%s\r\nTo: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: 52 BYE\r\nContent-Length: 0\r\n\r\n",
		e.ip, callerPort, e.ip, trunkPort, id, rr, e.ip, id, e.ip, c.fromTag, c.id)
	bye = withHeaderLines(bye, "Reason: SIP;cause=200;text=\"Call completed elsewhere\"", "Call-Info: <https://psap.example.com/end>;purpose=EmergencyCallData.Comment", "Geolocation: <cid:loc9@probe>")
	e.trunk.send(sbcPort, bye)
	gb := e.caller.recvMatching(3*time.Second, forCall(c.id, isRequest("BYE")))
	if gb == "" {
		add("trunk_bye", "none")
	} else {
		add("trunk_bye_headers", sameHeaders(bye, gb, []string{"Reason", "Call-Info", "Geolocation"}))
		e.caller.send(sbcPort, fixLength(strings.ReplaceAll(reply(gb, "200 OK", "", false), "TRUNKIP", e.ip)))
		e.trunk.recvMatching(3*time.Second, isStatus("200"))
	}
	return strings.Join(out, " ")
}

// trunkMsg sends the trunk's reply to req with the extra headers and, when ct is set, that body; it returns the message as sent (TRUNKIP replaced).
func (e *env) trunkMsg(req, status, tag string, extra []string, ct, body string) string {
	m := strings.ReplaceAll(reply(req, status, tag, true), "TRUNKIP", e.ip)
	m = withHeaderLines(m, extra...)
	if ct != "" {
		m = withCT(m, ct, body)
	} else {
		m = fixLength(m)
	}
	e.lastTrunkMsg = m
	e.trunk.send(sbcPort, m)
	return m
}

// nenaFinal: the trunk refuses the call with a final answer that carries i3 headers (424 Bad Location Information with Geolocation-Error, for one);
// the caller must receive the headers as sent.
func (e *env) nenaFinal(status string) string {
	id := "nenaf-" + strings.Fields(status)[0]
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, strings.Join(nenaRequestHeaders, "\r\n")+"\r\n"))
	inv := e.trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("INVITE")))
	if inv == "" {
		return "invite=none"
	}
	extra := []string{
		"Geolocation-Error: 100 ;code=\"Cannot Process Location\"",
		"Geolocation-Error: 200 ;code=\"Permission To Use Location Information\";label=x",
		"Call-Info: <https://psap.example.com/why>;purpose=EmergencyCallData.Comment",
		"Warning: 399 psap.example.com \"Bad location\"",
		"Retry-After: 5",
		"History-Info: <sip:psap@example.com>;index=1.1.1",
	}
	r := e.trunkMsg(inv, status, "tt"+id, extra, "", "")
	got := e.caller.recvMatching(3*time.Second, forCall(c.id, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 "+status[:3]) }))
	if got == "" {
		return "final=none"
	}
	return fmt.Sprintf("final_headers=%s", sameHeaders(r, got, []string{"Geolocation-Error", "Call-Info", "Warning", "Retry-After", "History-Info"}))
}

// nenaShape: an INVITE with the body in the given shape (see nenaBody), answered with a 200 in the same shape; prints whether each body crossed with
// only the SDP part changed ("refused" when the SBC would not relay it).
func (e *env) nenaShape(shape string) string {
	id := "nenas-" + shape
	c := &call{id: id, fromTag: "f" + id, ip: e.ip, noSDP: true}
	ct, body := nenaBody(shape, sdp(e.ip, 40000))
	extra := ""
	if strings.Contains(shape, "big") { // forty Call-Info values of 100 bytes in one header: a header of 4 KB
		var v []string
		for i := 0; i < 40; i++ {
			v = append(v, fmt.Sprintf("<https://provider%02d.example.com/%s>;purpose=EmergencyCallData.ProviderInfo", i, strings.Repeat("x", 40)))
		}
		extra = "Call-Info: " + strings.Join(v, ", ") + "\r\n"
	}
	inv := withCT(c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, extra), ct, body)
	e.caller.send(sbcPort, inv)
	got := e.trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("INVITE")))
	if got == "" {
		refusal := e.caller.recvMatching(3*time.Second, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 4") || strings.HasPrefix(m, "SIP/2.0 5") })
		return fmt.Sprintf("invite=refused caller=%q", firstLine(refusal))
	}
	out := fmt.Sprintf("invite_headers=%s invite_body=%t invite_anchored=%t invite_ct=%t", sameHeaders(inv, got, []string{"Call-Info"}), bodyKept(body, bodyOf(got), sdp(e.ip, 40000)), e.anchored("\r\n\r\n"+bodyOf(got)), strings.Contains(got, "Content-Type: "+ct+"\r\n"))
	ct2, body2 := nenaBody(shape, sdp(e.ip, 41000))
	e.trunkMsg(got, "200 OK", "tt"+id, nil, ct2, body2)
	ok200 := e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("200")))
	if ok200 == "" {
		return out + " 200=refused"
	}
	out += fmt.Sprintf(" 200_body=%t 200_anchored=%t 200_ct=%t", bodyKept(body2, bodyOf(ok200), sdp(e.ip, 41000)), e.anchored(ok200), strings.Contains(ok200, "Content-Type: "+ct2+"\r\n"))
	if strings.Contains(shape, "retx") { // the trunk sends the same 200 again (the first copy was lost on the way, say): the caller must get the same body
		e.trunk.send(sbcPort, e.lastTrunkMsg)
		again := e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("200")))
		out += fmt.Sprintf(" retx_same_body=%t retx_has_pidf=%t", again != "" && bodyOf(again) == bodyOf(ok200), strings.Contains(again, "application/pidf+xml"))
	}
	return out
}
