// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package relay

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// What each choice of media_source does at the relay this product ships, for the party that is guarded (the caller of the rig) and for a stranger that finds
// the media port. An outcome names who heard whom, first while the stranger sends (when there is one) and then while only the parties do:
//
//	c the caller heard the callee        e the callee heard the caller
//	s the stranger heard the callee      i the callee heard the stranger
//
// "*" is any: with follow the audio goes to whoever sent last, so while both send it is chance who hears how much.
//
// The tables of docs/NETWORK.md are made from this test: a change of the relay that changes an outcome is a change of what operators were told.

// mediaModes are the choices in the order of the columns of the tables.
var mediaModes = []string{config.MediaSourceAny, config.MediaSourceLearned, config.MediaSourceSignalled, config.MediaSourceFollow}

func outcome(caller, callee map[byte]int, others []map[byte]int, sent int) string {
	out := ""
	add := func(m map[byte]int, mark byte, letter string) {
		if m[mark] > sent/4 { // a loaded machine loses some, a changed address flaps
			out += letter
		}
	}
	add(caller, calleeMark, "c")
	add(callee, callerMark, "e")
	for _, o := range others {
		add(o, calleeMark, "s")
	}
	add(callee, strangerMark, "i")
	if out == "" {
		return "-"
	}
	return out
}

func asWanted(got, want string) bool {
	if rest, ok := strings.CutPrefix(want, "*"); ok {
		return strings.HasSuffix(got, rest)
	}
	return got == want
}

func (c *mediaCall) both() string {
	a, b, _ := c.listen(func() { c.talk(40, true, true) })
	return outcome(a, b, nil, 40)
}

// intrude has a stranger at addr send while the callee talks, and the caller too when callerToo is set; then the parties talk on.
func (c *mediaCall) intrude(addr string, callerToo bool) string {
	s := newParty(c.t, addr, strangerMark)
	a, b, o := c.listen(func() { c.talk(40, callerToo, true, s) }, s)
	return outcome(a, b, o, 40) + " " + c.both()
}

// move gives the caller another socket.
func (c *mediaCall) move(addr string) {
	n := newParty(c.t, addr, callerMark)
	n.out, n.in, n.seq = c.caller.out, c.caller.in, c.caller.seq
	c.caller = n
}

// settle has the call run until the relay has fixed what it learned (3 s after the last description).
func (c *mediaCall) settle() { c.talk(700, true, true) }

type mediaCase struct {
	name string
	set  func(*mediaCall) // before the first offer
	run  func(*mediaCall) string
	want [4]string // plain RTP, by mediaModes
	// srtp is what every choice gives when the guarded side is encrypted and the relay decrypts it; "" when it is as for plain RTP
	srtp string
}

const behindNAT = "127.0.0.77:30000" // what a party behind a translation signals: not where its packets come from

func all(s string) [4]string { return [4]string{s, s, s, s} }

func mediaCases() []mediaCase {
	return []mediaCase{
		{name: "an ordinary call", run: (*mediaCall).both, want: all("ce")},
		{name: "early media", run: func(c *mediaCall) string {
			// a 183 with a description, then the 200 with the same
			a, b, _ := c.listen(func() { c.talk(40, true, true) })
			early := outcome(a, b, nil, 40)
			c.answer("sendrecv")
			return early + " " + c.both()
		}, want: all("ce ce")},
		{name: "a party that is silent for 4 s", run: func(c *mediaCall) string { c.talk(800, false, true); return c.both() }, want: all("ce")},
		{name: "hold and resume", run: func(c *mediaCall) string {
			c.settle()
			c.invite("sendonly", "recvonly")
			time.Sleep(4 * time.Second)
			c.invite("sendrecv", "sendrecv")
			return c.both()
		}, want: all("ce")},
		{name: "hold with the address 0.0.0.0", run: func(c *mediaCall) string {
			c.settle()
			c.signalled = fmt.Sprintf("0.0.0.0:%d", c.caller.port())
			c.invite("sendonly", "recvonly")
			time.Sleep(4 * time.Second)
			c.signalled = ""
			c.invite("sendrecv", "sendrecv")
			return c.both()
		}, want: all("ce")},
		{name: "a re-INVITE moves the address", run: func(c *mediaCall) string {
			c.settle()
			c.move("127.0.0.8")
			c.invite("sendrecv", "sendrecv")
			return c.both()
		}, want: all("ce")},
		{name: "behind a translation", set: func(c *mediaCall) { c.signalled = behindNAT }, run: (*mediaCall).both, want: [4]string{"ce", "ce", "-", "ce"}},
		{name: "the address changes without a message", run: func(c *mediaCall) string { c.settle(); c.move("127.0.0.8"); return c.both() }, want: [4]string{"e", "-", "-", "ce"}},
		{name: "the port changes without a message", run: func(c *mediaCall) string { c.settle(); c.move("127.0.0.2"); return c.both() }, want: [4]string{"e", "-", "-", "ce"}},

		{name: "stranger before the first packet", run: func(c *mediaCall) string { return c.intrude("127.0.0.9", false) }, want: [4]string{"si ce", "si ce", "c ce", "si ce"}, srtp: "c ce"},
		{name: "stranger while the party is silent", run: func(c *mediaCall) string { time.Sleep(3200 * time.Millisecond); return c.intrude("127.0.0.9", false) },
			want: [4]string{"si e", "si -", "c ce", "si ce"}, srtp: "c ce"},
		{name: "stranger in the first seconds", run: func(c *mediaCall) string { c.talk(5, true, true); return c.intrude("127.0.0.9", true) }, want: [4]string{"cei ce", "ce ce", "ce ce", "* ce"}, srtp: "ce ce"},
		{name: "stranger in mid-call", run: func(c *mediaCall) string { c.settle(); return c.intrude("127.0.0.9", true) }, want: [4]string{"cei ce", "ce ce", "ce ce", "* ce"}, srtp: "ce ce"},
		{name: "stranger at the party's address", run: func(c *mediaCall) string { c.settle(); return c.intrude("127.0.0.2", true) }, want: [4]string{"cei ce", "ce ce", "ce ce", "* ce"}, srtp: "ce ce"},
		{name: "stranger after a pause", run: func(c *mediaCall) string {
			c.settle()
			time.Sleep(4 * time.Second)
			return c.intrude("127.0.0.9", false)
		},
			want: [4]string{"ci ce", "c ce", "c ce", "* ce"}, srtp: "c ce"},
		{name: "stranger after a re-INVITE", run: func(c *mediaCall) string {
			c.settle()
			c.invite("sendrecv", "sendrecv")
			return c.intrude("127.0.0.9", false)
		},
			want: [4]string{"si ce", "si ce", "c ce", "si ce"}, srtp: "c ce"},
	}
}

func TestMediaSourceAtTheRelay(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	ng, _, _ := rigRelay(t, 0)
	var wg sync.WaitGroup
	slots := make(chan struct{}, 24)
	for ci, k := range mediaCases() {
		for mi, mode := range mediaModes {
			for _, secure := range []bool{false, true} {
				wg.Add(1)
				slots <- struct{}{}
				go func() {
					defer func() { <-slots; wg.Done() }()
					want := k.want[mi]
					if secure {
						// the relay throws away what does not carry the call's key before it looks at where it came from
						if k.srtp != "" {
							want = k.srtp
						}
					}
					c := newMediaCall(t, ng, fmt.Sprintf("c%d-%d-%v", ci, mi, secure), config.MediaSourceFlags(mode), secure, k.set)
					if got := k.run(c); !asWanted(got, want) {
						t.Errorf("%s, media_source %s, srtp %v: %q, want %q", k.name, mode, secure, got, want)
					}
				}()
			}
		}
	}
	wg.Wait()
}

// A call restored by the other node of a pair keeps its choice, and a call taken over before the relay had fixed what it learned is not worse off.
func TestMediaSourceAfterATakeover(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	rigSessionDB(t)
	ng, kill, _ := rigRelay(t, 1)
	type held struct {
		c    *mediaCall
		mode int
		kind string
	}
	var calls []held
	kinds := []string{"settled", "young", "intruded", "nat"}
	for mi, mode := range mediaModes {
		for _, kind := range kinds {
			set := func(*mediaCall) {}
			if kind == "nat" {
				set = func(c *mediaCall) { c.signalled = behindNAT }
			}
			calls = append(calls, held{newMediaCall(t, ng, "t-"+mode+"-"+kind, config.MediaSourceFlags(mode), false, set), mi, kind})
		}
	}
	each := func(f func(held)) {
		var wg sync.WaitGroup
		for _, h := range calls {
			wg.Add(1)
			go func() { defer wg.Done(); f(h) }()
		}
		wg.Wait()
	}
	each(func(h held) {
		if h.kind != "young" {
			h.c.settle()
		}
	})
	time.Sleep(time.Second) // the sessions are written behind the calls
	kill()
	rigRelay(t, 2)
	want := map[string][4]string{"settled": all("ce"), "young": all("ce"), "intruded": {"cei ce", "ce ce", "ce ce", "* ce"}, "nat": {"ce", "ce", "-", "ce"}}
	each(func(h held) {
		got := ""
		if h.kind == "intruded" {
			got = h.c.intrude("127.0.0.9", true)
		} else {
			got = h.c.both()
		}
		if !asWanted(got, want[h.kind][h.mode]) {
			t.Errorf("%s call, media_source %s: %q after the takeover, want %q", h.kind, mediaModes[h.mode], got, want[h.kind][h.mode])
		}
	})
}

// The side that answers is guarded by the words in its answer: a trunk that is called.
func TestMediaSourceOfTheSideThatAnswers(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	ng, _, _ := rigRelay(t, 0)
	run := func(mode, kind string) string {
		c := newMediaCall(t, ng, "a-"+mode+"-"+kind, "", false, func(c *mediaCall) { c.answerGuard = config.MediaSourceFlags(mode) })
		s := newParty(t, "127.0.0.9", strangerMark)
		send := func(callee bool) string {
			caller, _, o := c.listen(func() {
				for range 40 {
					c.caller.sendTo(c.forCaller)
					s.sendTo(c.forCallee)
					if callee {
						c.callee.sendTo(c.forCallee)
					}
					time.Sleep(step)
				}
			}, s)
			out := ""
			if caller[strangerMark] > 10 {
				out += "i"
			}
			if o[0][callerMark] > 10 {
				out += "s"
			}
			return out
		}
		if kind == "first" {
			return send(false) + " " + c.both()
		}
		c.settle()
		return send(true) + " " + c.both()
	}
	want := map[string][2]string{config.MediaSourceAny: {"is ce", "i ce"}, config.MediaSourceLearned: {"is ce", " ce"}, config.MediaSourceSignalled: {" ce", " ce"}, config.MediaSourceFollow: {"is ce", "* ce"}}
	for _, mode := range mediaModes {
		for i, kind := range []string{"first", "mid-call"} {
			if got := run(mode, kind); !asWanted(got, want[mode][i]) {
				t.Errorf("media_source %s, stranger %s: %q, want %q", mode, kind, got, want[mode][i])
			}
		}
	}
}

// rtcpPair gives a party two sockets in a row, as RTP and RTCP are.
func rtcpPair(t *testing.T, addr string, mark byte) (rtp, rtcp *party) {
	t.Helper()
	for range 50 {
		rtp = newParty(t, addr, mark)
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(addr), Port: rtp.port() + 1})
		if err != nil {
			continue
		}
		t.Cleanup(func() { _ = c.Close() })
		return rtp, &party{t: t, conn: c, mark: mark, ssrc: mark}
	}
	t.Fatal("no two ports in a row")
	return nil, nil
}

// report sends a receiver report whose SSRC is the party's mark.
func (p *party) report(port int) {
	_, _ = p.conn.WriteToUDP([]byte{0x80, 201, 0, 1, 0, 0, 0, p.mark}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
}

func (p *party) reports() (marks []byte) {
	buf := make([]byte, 2048)
	for {
		_ = p.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _, err := p.conn.ReadFromUDP(buf)
		if err != nil {
			return marks
		}
		if n >= 8 && buf[1] == 201 && !slices.Contains(marks, buf[7]) {
			marks = append(marks, buf[7])
		}
	}
}

// RTCP is guarded as RTP is: the relay makes the same check for the second port.
func TestMediaSourceOfRTCP(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	ng, _, _ := rigRelay(t, 0)
	for _, mode := range mediaModes {
		c := &mediaCall{t: t, ng: ng, id: "rtcp-" + mode, guard: config.MediaSourceFlags(mode)}
		var callerRTCP, calleeRTCP *party
		c.caller, callerRTCP = rtcpPair(t, "127.0.0.2", callerMark)
		c.callee, calleeRTCP = rtcpPair(t, "127.0.0.3", calleeMark)
		c.invite("sendrecv", "sendrecv")
		c.talk(10, true, true)
		stranger := newParty(t, "127.0.0.9", strangerMark)
		for range 5 {
			callerRTCP.report(c.forCaller + 1)
			calleeRTCP.report(c.forCallee + 1)
			time.Sleep(step)
		}
		stranger.report(c.forCaller + 1)
		at, by := calleeRTCP.reports(), callerRTCP.reports()
		if !slices.Contains(at, byte(callerMark)) || !slices.Contains(by, byte(calleeMark)) {
			t.Errorf("media_source %s: the parties do not get each other's reports: %x %x", mode, at, by)
		}
		guarded := mode == config.MediaSourceLearned || mode == config.MediaSourceSignalled
		if got := slices.Contains(at, byte(strangerMark)); got == guarded {
			t.Errorf("media_source %s: a stranger's report passed: %v", mode, got)
		}
	}
}

// The watch with the real relay: it tells a second sender and an address that changed, and nothing about calls that are in order.
func TestTheWatchOverTheSourcesOfMedia(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	ng, _, _ := rigRelay(t, 0)
	calls := map[string]*mediaCall{}
	for id, mode := range map[string]string{"good": "", "nat": "", "intruded": "", "refused": config.MediaSourceSignalled, "roams": config.MediaSourceFollow, "moves": ""} {
		calls[id] = newMediaCall(t, ng, id, config.MediaSourceFlags(mode), false, func(c *mediaCall) {
			if id == "nat" {
				c.signalled = behindNAT
			}
		})
	}
	stranger := newParty(t, "127.0.0.9", strangerMark)
	talk := func(d time.Duration, strangers bool) {
		for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			for id, c := range calls {
				c.caller.sendTo(c.forCaller)
				c.callee.sendTo(c.forCallee)
				if strangers && (id == "intruded" || id == "refused") {
					stranger.sendTo(c.forCaller)
				}
			}
		}
	}
	look := func(prev MediaState, strangers bool) MediaState {
		st, err := WatchMedia(context.Background(), ng, prev, time.Now, func(_ context.Context, d time.Duration) { talk(d, strangers) })
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	names := func(e MediaEvents) string {
		var out []string
		for _, c := range e.Calls {
			out = append(out, c.ID)
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	talk(4*time.Second, false)
	st := look(MediaState{}, false)
	if names(st.Unexpected)+names(st.Changed) != "" {
		t.Fatalf("calls in order: %+v %+v", st.Unexpected, st.Changed)
	}
	calls["roams"].move("127.0.0.8")
	calls["moves"].move("127.0.0.8")
	calls["moves"].invite("sendrecv", "sendrecv")
	talk(4*time.Second, true)
	st = look(st, true)
	if got := names(st.Unexpected); got != "intruded refused" {
		t.Errorf("a stranger sends into intruded and refused: %q", got)
	}
	if got := names(st.Changed); got != "roams" {
		t.Errorf("the address of roams changed: %q", got)
	}
}
