// SPDX-License-Identifier: AGPL-3.0-only

package main

// Codec lists (docs/CONFIG.md, allowed_codecs): codec-call:OFFER:ANSWER, and hold-codec-call:OFFER:ANSWER[:[REFUSED!]REINVITE], which waits for /work/continue when the
// call is up (after /work/established), and for /work/finish after the re-INVITE (/work/reinvited). With REFUSED the trunk first offers those codecs in a re-INVITE that
// the caller refuses, and the scenario waits for /work/again (after /work/refused).
//
//	A caller offers OFFER to the trunk and the trunk answers with ANSWER. Each is a comma list of codec names: PCMU PCMA G722 G729 opus telephone-event, and
//	the words video (an H264 stream) and text (a T.140 stream). Prints what the trunk was offered and what the caller was answered, as the codecs of each media
//	line, and how the call went.

import (
	"fmt"
	"strings"
	"time"
)

// codecTable is the payload type of each name the scenario uses.
var codecTable = []struct {
	name string
	pt   int
	line string
}{
	{"PCMU", 0, "PCMU/8000"}, {"PCMA", 8, "PCMA/8000"}, {"G722", 9, "G722/8000"}, {"G729", 18, "G729/8000"},
	{"telephone-event", 101, "telephone-event/8000"}, {"opus", 96, "opus/48000/2"},
	{"AMR-WB", 104, "AMR-WB/16000\r\na=fmtp:104 octet-align=1;mode-change-capability=2"},
}

// codecSDP builds an SDP from a comma list of names.
func codecSDP(ip string, port int, list string) string {
	if kind, ok := strings.CutPrefix(list, "bad-"); ok {
		return badSDP(ip, port, kind)
	}
	var audio, video, text []string
	var dead bool
	for _, n := range strings.Split(list, ",") {
		switch n {
		case "", "none":
		case "audio0": // an audio line that is switched off
			dead = true
		case "video":
			video = append(video, "H264")
		case "text":
			text = append(text, "t140")
		default:
			audio = append(audio, n)
		}
	}
	b := fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\n", ip, ip)
	if dead {
		b += "m=audio 0 RTP/AVP 18\r\na=rtpmap:18 G729/8000\r\n"
	}
	if len(audio) > 0 {
		var pts, maps []string
		for _, n := range audio {
			bare := strings.HasSuffix(n, "*") // a static payload type named by its number alone, with no rtpmap line
			for _, c := range codecTable {
				if c.name == strings.TrimSuffix(n, "*") {
					pts = append(pts, fmt.Sprint(c.pt))
					if !bare {
						maps = append(maps, fmt.Sprintf("a=rtpmap:%d %s\r\n", c.pt, c.line))
					}
				}
			}
		}
		b += fmt.Sprintf("m=audio %d RTP/AVP %s\r\n%s", port, strings.Join(pts, " "), strings.Join(maps, ""))
	}
	if len(video) > 0 {
		b += fmt.Sprintf("m=video %d RTP/AVP 102\r\na=rtpmap:102 H264/90000\r\n", port+2)
	}
	if len(text) > 0 {
		b += fmt.Sprintf("m=text %d RTP/AVP 103\r\na=rtpmap:103 t140/1000\r\n", port+4)
	}
	return b
}

// codecsOf reports the codecs of each media line of a message's SDP: "audio=PCMU,PCMA video=H264 text=t140"; "-" for a line with none left, and "none" for no
// media line.
func codecsOf(msg string) string {
	_, body, _ := strings.Cut(msg, "\r\n\r\n")
	names := map[string]string{} // payload type -> name
	type media struct {
		kind string
		pts  []string
	}
	var ms []media
	for _, l := range strings.Split(body, "\r\n") {
		switch {
		case strings.HasPrefix(l, "m="):
			f := strings.Fields(strings.TrimPrefix(l, "m="))
			if len(f) >= 4 && f[1] != "0" {
				ms = append(ms, media{kind: f[0], pts: f[3:]})
			} else if len(f) >= 1 {
				ms = append(ms, media{kind: f[0] + "(off)"})
			}
		case strings.HasPrefix(l, "a=rtpmap:"):
			if pt, rest, ok := strings.Cut(strings.TrimPrefix(l, "a=rtpmap:"), " "); ok {
				names[pt], _, _ = strings.Cut(rest, "/")
			}
		}
	}
	var out []string
	for _, m := range ms {
		var ns []string
		for _, pt := range m.pts {
			n := names[pt]
			if n == "" {
				for _, c := range codecTable {
					if fmt.Sprint(c.pt) == pt {
						n = c.name
					}
				}
			}
			if n == "" {
				n = "pt" + pt
			}
			ns = append(ns, n)
		}
		if len(ns) == 0 {
			ns = []string{"-"}
		}
		out = append(out, m.kind+"="+strings.Join(ns, ","))
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, " ")
}

// codecCall is one call to the usual trunk.
func (e *env) codecCall(offer, answer, reinvite string, hold bool) string {
	id := fmt.Sprintf("cc%d", time.Now().UnixNano()%1000000000000)
	c := &call{id: id, fromTag: "f" + id, ip: e.ip, sdpBody: codecSDP(e.ip, 40000, offer)}
	if offer == "nosdp" { // a late offer: the trunk makes the offer
		c.sdpBody, c.noSDP = "", true
	}
	req := c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, "")
	if offer == "bad-multi" {
		req = strings.Replace(req, "Content-Type: application/sdp", "Content-Type: multipart/mixed;boundary=cb", 1)
	}
	e.caller.send(sbcPort, req)
	inv := e.trunk.recvMatching(4*time.Second, forCall(id, isRequest("INVITE")))
	if inv == "" {
		return "trunk=none status=" + status(e.caller.recvMatching(2*time.Second, finalFor(id)))
	}
	out := "trunk_offer=[" + codecsOf(inv) + "]"
	e.trunk.send(sbcPort, fixLength(withBody(reply(inv, "200 OK", "tt"+id, true), codecSDP(e.ip, 41000, answer))))
	ok200 := e.caller.recvMatching(4*time.Second, forCall(id, isStatus("200")))
	if ok200 == "" {
		return out + " status=" + status(e.caller.recvMatching(time.Second, finalFor(id)))
	}
	out += " caller_answer=[" + codecsOf(ok200) + "] status=200"
	rrs := headers(ok200, "Record-Route")
	if len(rrs) > 0 {
		contact := fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort)
		e.caller.send(sbcPort, c.request("ACK", contact, "tt"+id, 1, []string{rrs[0]}, ""))
		if hold {
			signal("established")
			if !waitFor("continue", 60*time.Second) {
				return "FAIL no-continue-signal"
			}
		}
		if refused, rest, ok := strings.Cut(reinvite, "!"); ok {
			reinvite = rest
			body := codecSDP(e.ip, 41000, refused)
			e.trunk.send(sbcPort, e.trunkReInvite(c, id, rrs[0], 49, body))
			got := e.caller.recvMatching(2*time.Second, isRequest("INVITE"))
			if got == "" {
				return "FAIL the re-INVITE to be refused did not come"
			}
			e.caller.send(sbcPort, fixLength(reply(got, "488 Not Acceptable Here", "", false)))
			if e.trunk.recvMatching(2*time.Second, isStatus("488")) == "" {
				return "FAIL the refusal did not come"
			}
			signal("refused")
			if !waitFor("again", 60*time.Second) {
				return "FAIL no-again-signal"
			}
		}
		if reinvite != "" {
			out += e.codecReInvite(c, id, rrs[0], reinvite)
			if hold {
				signal("reinvited")
				if !waitFor("finish", 60*time.Second) {
					return "FAIL no-finish-signal"
				}
			}
		}
		e.caller.send(sbcPort, c.request("BYE", contact, "tt"+id, 2, []string{rrs[0]}, ""))
		if bye := e.trunk.recvMatching(3*time.Second, forCall(id, isRequest("BYE"))); bye != "" {
			e.trunk.send(sbcPort, fixLength(reply(bye, "200 OK", "", false)))
		}
	}
	return out
}

// codecReInvite is the trunk's own re-INVITE of an established call, offering the codecs of list: "reinvite=relayed caller_offer=[...]" when the caller sees it,
// "reinvite=488 caller_saw=none" when the SBC refuses it.
func (e *env) codecReInvite(c *call, id, route, list string) string {
	e.trunk.send(sbcPort, e.trunkReInvite(c, id, route, 50, codecSDP(e.ip, 41000, list)))
	if got := e.caller.recvMatching(2*time.Second, isRequest("INVITE")); got != "" {
		ok := fixLength(withBody(reply(got, "200 OK", "", true), codecSDP(e.ip, 40000, "PCMU")))
		e.caller.send(sbcPort, ok)
		return " reinvite=relayed caller_offer=[" + codecsOf(got) + "]"
	}
	return " reinvite=" + status(e.trunk.recvMatching(2*time.Second, isStatus("488"))) + " caller_saw=none"
}

func (e *env) trunkReInvite(c *call, id, route string, cseq int, body string) string {
	return fmt.Sprintf("INVITE sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKcodecri%d\r\nMax-Forwards: 70\r\nRoute: %s\r\n"+
		"From: <sip:callee@%s>;tag=tt%s\r\nTo: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: %d INVITE\r\nContact: <sip:trunk@%s:%d>\r\n"+
		"Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s",
		e.ip, callerPort, e.ip, trunkPort, cseq, route, e.ip, id, e.ip, c.fromTag, id, cseq, e.ip, trunkPort, len(body), body)
}

// badSDP is an SDP that a reader of the codec lines could take the wrong way (the trunk allows PCMU, never G.729):
//
//	zero     payload type 0 on the line, but "a=rtpmap:00" names G.729 under the number 00, which the relay reads as 0
//	dup      payload type 96 mapped twice, first to G.729, then to PCMU
//	app      PCMU audio, and a second, application stream that carries G.729
//	vt       an rtpmap line with a vertical tab inside the name
//	multi    a multipart body: the SDP part offers static G.729, a later part holds a line that names payload type 18 PCMU
func badSDP(ip string, port int, kind string) string {
	head := fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\n", ip, ip)
	switch kind {
	case "zero":
		return head + fmt.Sprintf("m=audio %d RTP/AVP 0\r\na=rtpmap:00 G729/8000\r\n", port)
	case "dup":
		return head + fmt.Sprintf("m=audio %d RTP/AVP 96\r\na=rtpmap:96 G729/8000\r\na=rtpmap:96 PCMU/8000\r\n", port)
	case "app":
		return head + fmt.Sprintf("m=audio %d RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\nm=application %d RTP/AVP 18\r\na=rtpmap:18 G729/8000\r\n", port, port+2)
	case "vt":
		return head + fmt.Sprintf("m=audio %d RTP/AVP 96\r\na=rtpmap:96 PCMU\v/8000\r\n", port)
	}
	return "--cb\r\nContent-Type: application/sdp\r\n\r\n" + head + fmt.Sprintf("m=audio %d RTP/AVP 18\r\n", port) +
		"\r\n--cb\r\nContent-Type: text/plain\r\n\r\na=rtpmap:18 PCMU/8000\r\n--cb--\r\n"
}
