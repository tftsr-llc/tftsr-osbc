// SPDX-License-Identifier: AGPL-3.0-only

package main

// Codec lists (docs/CONFIG.md, allowed_codecs): codec-call:OFFER:ANSWER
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
}

// codecSDP builds an SDP from a comma list of names.
func codecSDP(ip string, port int, list string) string {
	var audio, video, text []string
	for _, n := range strings.Split(list, ",") {
		switch n {
		case "", "none":
		case "video":
			video = append(video, "H264")
		case "text":
			text = append(text, "t140")
		default:
			audio = append(audio, n)
		}
	}
	b := fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\n", ip, ip)
	if len(audio) > 0 {
		var pts, maps []string
		for _, n := range audio {
			for _, c := range codecTable {
				if c.name == n {
					pts, maps = append(pts, fmt.Sprint(c.pt)), append(maps, fmt.Sprintf("a=rtpmap:%d %s\r\n", c.pt, c.line))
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
func (e *env) codecCall(offer, answer string) string {
	id := fmt.Sprintf("cc%d", time.Now().UnixNano()%1000000000000)
	c := &call{id: id, fromTag: "f" + id, ip: e.ip, sdpBody: codecSDP(e.ip, 40000, offer)}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	inv := e.trunk.recvMatching(4*time.Second, forCall(id, isRequest("INVITE")))
	if inv == "" {
		return "trunk=none status=" + status(e.caller.recvMatching(2*time.Second, finalFor(id)))
	}
	out := "trunk_offer=[" + codecsOf(inv) + "]"
	ok := fixLength(withBody(reply(inv, "200 OK", "tt"+id, true), codecSDP("TRUNKIP", 41000, answer)))
	e.trunk.send(sbcPort, strings.ReplaceAll(ok, "TRUNKIP", e.ip))
	ok200 := e.caller.recvMatching(4*time.Second, forCall(id, isStatus("200")))
	if ok200 == "" {
		return out + " status=" + status(e.caller.recvMatching(time.Second, finalFor(id)))
	}
	out += " caller_answer=[" + codecsOf(ok200) + "] status=200"
	if rrs := headers(ok200, "Record-Route"); len(rrs) > 0 {
		contact := fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort)
		e.caller.send(sbcPort, c.request("ACK", contact, "tt"+id, 1, []string{rrs[0]}, ""))
		e.caller.send(sbcPort, c.request("BYE", contact, "tt"+id, 2, []string{rrs[0]}, ""))
		if bye := e.trunk.recvMatching(3*time.Second, forCall(id, isRequest("BYE"))); bye != "" {
			e.trunk.send(sbcPort, fixLength(strings.ReplaceAll(reply(bye, "200 OK", "", false), "TRUNKIP", e.ip)))
		}
	}
	return out
}
