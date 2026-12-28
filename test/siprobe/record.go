// SPDX-License-Identifier: AGPL-3.0-only

package main

// A call that the SBC records, with its audio (docs/SIPREC.md): record-call:OFFER:ANSWER:TAKES.
//
//	A caller offers OFFER to the trunk and the trunk answers with ANSWER (codec names, see codec.go). A recording server at port recorderPort takes only the codecs
//	TAKES of what the recording client offers it. Both sides talk, in the first codec of ANSWER till the recording server gets both, then in each other one. In the last
//	but the digits they go on talking (after /work/recorded) till /work/finish, then the caller hangs up. Prints the payload types that each socket got, in the order
//	they came first, and whether the recording was ended by a BYE.

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const recorderPort = 5090

// ear is a media socket, and the payload types that came to it.
type ear struct {
	c   *net.UDPConn
	mu  sync.Mutex
	pts []int
}

func (e *env) listenMedia() (*ear, error) {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(e.ip)})
	if err != nil {
		return nil, err
	}
	x := &ear{c: c}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n != 172 { // not the audio of the probe, 20 ms of it
				continue
			}
			x.mu.Lock()
			if pt := int(buf[1] & 0x7f); !slices.Contains(x.pts, pt) {
				x.pts = append(x.pts, pt)
			}
			x.mu.Unlock()
		}
	}()
	return x, nil
}

func (x *ear) port() int { return x.c.LocalAddr().(*net.UDPAddr).Port }

func (x *ear) got() []int {
	x.mu.Lock()
	defer x.mu.Unlock()
	return slices.Clone(x.pts)
}

// mediaOf is where an SDP wants its audio.
func mediaOf(msg string) *net.UDPAddr {
	_, body, _ := strings.Cut(msg, "\r\n\r\n")
	a := &net.UDPAddr{}
	for _, l := range strings.Split(body, "\r\n") {
		f := strings.Fields(l)
		switch {
		case strings.HasPrefix(l, "c=IN ") && len(f) == 3:
			a.IP = net.ParseIP(f[2])
		case strings.HasPrefix(l, "m=audio ") && a.Port == 0:
			a.Port, _ = strconv.Atoi(f[1])
		}
	}
	return a
}

func (e *env) recordCall(offer, answer, takes string) string {
	var ears [4]*ear // the caller, the trunk, and the recording server's two
	for i := range ears {
		x, err := e.listenMedia()
		if err != nil {
			return "FAIL " + err.Error()
		}
		defer func() { _ = x.c.Close() }()
		ears[i] = x
	}
	caller, trunk, rec1, rec2 := ears[0], ears[1], ears[2], ears[3]
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(e.ip), Port: recorderPort})
	if err != nil {
		return "FAIL " + err.Error()
	}
	defer func() { _ = srv.Close() }()
	ended := make(chan struct{})
	go func() {
		buf := make([]byte, 65536)
		for over := false; ; {
			n, from, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			msg, body := string(buf[:n]), ""
			switch method, _, _ := strings.Cut(msg, " "); method {
			case "INVITE":
				one := func(p int) string { s := codecSDP(e.ip, p, takes); return s[strings.Index(s, "m="):] }
				whole := codecSDP(e.ip, rec1.port(), takes)
				body = whole[:strings.Index(whole, "m=")] + one(rec1.port()) + "a=recvonly\r\n" + one(rec2.port()) + "a=recvonly\r\n"
			case "BYE":
				if !over {
					over = true
					close(ended)
				}
			default:
				continue
			}
			ok := reply(msg, "200 OK", "rec", false)
			if body != "" {
				ok = withBody(ok, body)
			}
			ok = strings.ReplaceAll(strings.ReplaceAll(ok, fmt.Sprintf("TRUNKIP:%d", trunkPort), fmt.Sprintf("%s:%d", e.ip, recorderPort)), "TRUNKIP", e.ip)
			_, _ = srv.WriteToUDP([]byte(fixLength(ok)), from)
		}
	}()

	id := fmt.Sprintf("rec%d", time.Now().UnixNano()%1000000000000)
	c := &call{id: id, fromTag: "f" + id, ip: e.ip, sdpBody: codecSDP(e.ip, caller.port(), offer)}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	inv := e.trunk.recvMatching(4*time.Second, forCall(id, isRequest("INVITE")))
	if inv == "" {
		return "FAIL the trunk got no INVITE"
	}
	e.trunk.send(sbcPort, fixLength(withBody(reply(inv, "200 OK", "tt"+id, true), codecSDP(e.ip, trunk.port(), answer))))
	ok200 := e.caller.recvMatching(4*time.Second, forCall(id, isStatus("200")))
	if ok200 == "" || len(headers(ok200, "Record-Route")) == 0 {
		return "FAIL the caller got no 200"
	}
	route, contact := headers(ok200, "Record-Route")[0], fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort)
	e.caller.send(sbcPort, c.request("ACK", contact, "tt"+id, 1, []string{route}, ""))

	toTrunk, toCaller, seq := mediaOf(ok200), mediaOf(inv), 0
	talk := func(pt int) {
		p := make([]byte, 172)
		p[0], p[1], p[2], p[3] = 0x80, byte(pt&0x7f), byte(seq>>8&0xff), byte(seq&0xff)
		stamp := seq * 160
		p[5], p[6], p[7], p[11] = byte(stamp>>16&0xff), byte(stamp>>8&0xff), byte(stamp&0xff), 0x42
		_, _ = caller.c.WriteToUDP(p, toTrunk)
		p[11] = 0x43
		_, _ = trunk.c.WriteToUDP(p, toCaller)
		seq++
		time.Sleep(5 * time.Millisecond)
	}
	last := 0
	for _, name := range strings.Split(answer, ",") {
		pt := 0
		for _, k := range codecTable {
			if k.name == name {
				pt = k.pt
			}
		}
		for end := time.Now().Add(15 * time.Second); ; {
			talk(pt)
			if slices.Contains(rec1.got(), pt) && slices.Contains(rec2.got(), pt) || time.Now().After(end) {
				break
			}
		}
		if name != "telephone-event" {
			last = pt
		}
	}
	signal("recorded")
	finish := make(chan bool, 1)
	go func() { finish <- waitFor("finish", 60*time.Second) }()
	for done := false; !done; {
		select {
		case ok := <-finish:
			if !ok {
				return "FAIL no-finish-signal"
			}
			done = true
		default:
			talk(last)
		}
	}
	e.caller.send(sbcPort, c.request("BYE", contact, "tt"+id, 2, []string{route}, ""))
	if bye := e.trunk.recvMatching(3*time.Second, forCall(id, isRequest("BYE"))); bye != "" {
		e.trunk.send(sbcPort, fixLength(reply(bye, "200 OK", "", false)))
	}
	over := "no"
	select {
	case <-ended:
		over = "yes"
	case <-time.After(20 * time.Second):
	}
	return fmt.Sprintf("recorded=%v,%v call=%v,%v ended=%s", rec1.got(), rec2.got(), trunk.got(), caller.got(), over)
}
