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
	return c.intrudeFor(40, addr, callerToo)
}

func (c *mediaCall) intrudeFor(n int, addr string, callerToo bool) string {
	s := newParty(c.t, addr, strangerMark)
	a, b, o := c.listen(func() { c.talk(n, callerToo, true, s) }, s)
	return outcome(a, b, o, n) + " " + c.both()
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
		// when he goes on until the relay has fixed what it learned (3 s) it is not over with him: only the next description gives the party its audio back
		{name: "stranger for 4 s after a re-INVITE, then another re-INVITE", run: func(c *mediaCall) string {
			c.settle()
			c.invite("sendrecv", "sendrecv")
			got := c.intrudeFor(800, "127.0.0.9", false)
			c.invite("sendrecv", "sendrecv")
			return got + " " + c.both()
		},
			want: [4]string{"si e ce", "si - ce", "c ce ce", "si ce ce"}, srtp: "c ce ce"},
	}
}

// SRTP keeps out who does not know the key, and nobody who sees the traffic and sends the party's own packets again from another address: they carry a good key,
// and the relay learns the address from them. He is sent the audio (encrypted: only this test can open it), and the party is not.
func TestRepeatedPacketsOfAnEncryptedParty(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	ng, _, _ := rigRelay(t, 0)
	var wg sync.WaitGroup
	for mi, mode := range mediaModes {
		for when, want := range map[string][4]string{
			"in mid-call":       {"ce ce", "c ce", "c ce", "* ce"},
			"after a re-INVITE": {"es e", "es -", "c ce", "es ce"},
		} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c := newMediaCall(t, ng, "again-"+mode+"-"+when, config.MediaSourceFlags(mode), true, nil)
				c.settle()
				if when != "in mid-call" {
					c.invite("sendrecv", "sendrecv")
				}
				s := newParty(t, "127.0.0.9", strangerMark)
				s.in = c.caller.in
				a, b, o := c.listen(func() {
					for i := range 800 {
						s.send(c.caller.packet(i%c.caller.seq), c.forCaller)
						c.callee.sendTo(c.forCallee)
						time.Sleep(step)
					}
				}, s)
				if got := outcome(a, b, o, 800) + " " + c.both(); !asWanted(got, want[mi]) {
					t.Errorf("%s, media_source %s: %q, want %q", when, mode, got, want[mi])
				}
			}()
		}
	}
	wg.Wait()
}

// follow is weaker than its name: the relay remembers the best address a party ever sent from (the signalled one, then the same host, then the same port, then any
// other) and goes back to it after each packet from a worse one, so a party that moves to a worse one is sent about every other packet.
func TestFollowLosesPacketsOfAPartyThatMovesAway(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	ng, _, _ := rigRelay(t, 0)
	const translated = "127.0.0.77" // where a party behind a translation says it is
	for _, k := range []struct {
		name               string
		signalled          string // the host it signals, or "" for its own
		signalsPort        bool   // the port it signals is the one it sends from
		keepsPort, allHere bool   // it moves to another host with the same port; it hears everything afterwards
	}{
		{"no translation, another host", "", true, false, false},
		{"a translation that changes the port", translated, false, false, true},
		{"a translation that keeps the port, before and after", translated, true, true, true},
		{"a translation that keeps the port, then another port", translated, true, false, false},
	} {
		c := newMediaCall(t, ng, "follow-"+strings.ReplaceAll(k.name, " ", "-"), config.MediaSourceFlags(config.MediaSourceFollow), false, func(c *mediaCall) {
			if k.signalled != "" {
				port := 30000
				if k.signalsPort {
					port = c.caller.port()
				}
				c.signalled = fmt.Sprintf("%s:%d", k.signalled, port)
			}
		})
		c.settle()
		old := c.caller
		c.move("127.0.0.8")
		if k.keepsPort {
			conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.8"), Port: old.port()})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			c.caller.conn = conn
		}
		heard, _, _ := c.listen(func() { c.talk(150, true, true) })
		n := heard[calleeMark]
		t.Logf("%s: heard %d of 150", k.name, n)
		if (k.allHere && n < 130) || (!k.allHere && (n < 45 || n > 105)) {
			t.Errorf("%s: heard %d of 150, all of it %v", k.name, n, k.allHere)
		}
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
		return rtp, &party{t: t, conn: c, mark: mark, ssrc: uint32(mark)}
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

// The watch with the relay as this product ships it: it tells what a held side threw away and an address that changed, and nothing about calls that are in order.
// The shipped configuration lists no RTP sources (ssrc-reporting = none, docs/SDP-LIMITS.md), so with media_source any a second sender beside the party is not seen.
func TestTheWatchOverTheSourcesOfMedia(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	watchTheSources(t, "refused")
}

// With a relay that lists the sources of a stream a second sender is told too. Two kinds of stranger it does not see (docs/NETWORK.md says so): one who copies the
// party's number (SSRC), and one in the place of a party that has been silent from the start.
func TestTheWatchWithARelayThatListsTheSources(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	watchTheSources(t, "intruded refused rotating", "--ssrc-reporting=full")
}

func watchTheSources(t *testing.T, unexpected string, relayArgs ...string) {
	t.Helper()
	ng, _, _ := rigRelay(t, 0, relayArgs...)
	calls := map[string]*mediaCall{}
	for id, mode := range map[string]string{"good": "", "nat": "", "intruded": "", "copied": "", "rotating": "", "first": "", "sos": "", "refused": config.MediaSourceSignalled,
		"roams": config.MediaSourceFollow, "moves": ""} {
		calls[id] = newMediaCall(t, ng, id, config.MediaSourceFlags(mode), false, func(c *mediaCall) {
			switch id {
			case "nat", "roams": // the relay sends steadily to a party that follow follows only when it never sent from where it signalled
				c.signalled = behindNAT
			case "sos":
				c.label = EmergencyLabel
			}
		})
	}
	strangers := map[string]*party{}
	for _, id := range []string{"intruded", "copied", "rotating", "first", "sos", "refused"} {
		strangers[id] = newParty(t, "127.0.0.9", strangerMark)
	}
	strangers["copied"].ssrc = callerMark
	silent := map[string]bool{"first": true}
	intrude := false
	send := func() {
		for id, c := range calls {
			if !silent[id] {
				c.caller.sendTo(c.forCaller)
			}
			c.callee.sendTo(c.forCallee)
			if s := strangers[id]; s != nil && intrude {
				if id == "rotating" {
					s.ssrc++
				}
				s.sendTo(c.forCaller)
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	// talk goes on until the relay says that it is so for the caller's side of the call: how long that takes depends on the machine
	talk := func(id, what string, is func(MediaStream) bool) {
		t.Helper()
		for end := time.Now().Add(time.Minute); ; {
			for range 10 {
				send()
			}
			m, err := ng.MediaOf(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			if is(m.Streams["ft/1"]) {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("%s: the relay did not get as far as %q: %+v", id, what, m)
			}
		}
	}
	look := func(prev MediaState) MediaState {
		st, err := WatchMedia(context.Background(), ng, prev, time.Now, func(_ context.Context, d time.Duration) {
			for end := time.Now().Add(d); time.Now().Before(end); {
				send()
			}
		})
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
	fixed := func(s MediaStream) bool { return s.Fixed }
	at := func(host string) func(MediaStream) bool {
		return func(s MediaStream) bool { return s.Fixed && strings.HasPrefix(s.Far, host+":") }
	}
	for id := range calls {
		if id != "first" && id != "refused" { // nothing is learned there
			talk(id, "fixed", fixed)
		}
	}
	st := look(MediaState{})
	if names(st.Unexpected)+names(st.Changed) != "" {
		t.Fatalf("calls in order: %+v %+v", st.Unexpected, st.Changed)
	}
	calls["roams"].move("127.0.0.8")
	calls["moves"].move("127.0.0.8")
	calls["moves"].invite("sendrecv", "sendrecv")
	calls["sos"].invite("sendrecv", "sendrecv")
	intrude, silent["sos"] = true, true
	talk("roams", "moved", at("127.0.0.8"))
	talk("moves", "moved", at("127.0.0.8"))
	talk("sos", "taken over", at("127.0.0.9"))
	talk("first", "taken over", at("127.0.0.9"))
	refused := st.Seen["refused"].Streams["ft/1"].Errors
	talk("refused", "refused", func(s MediaStream) bool { return s.Errors-refused >= mediaRefused })
	st = look(st)
	if got := names(st.Unexpected); got != unexpected {
		t.Errorf("a stranger sends into intruded, refused and rotating, of which %q are to be told: %q", unexpected, got)
	}
	if got := names(st.Changed); got != "roams sos" {
		t.Errorf("the address of roams and sos changed: %q", got)
	}
	if got := names(st.Changed.Of(true)); got != "sos" {
		t.Errorf("the emergency call is sos: %q", got)
	}
}
