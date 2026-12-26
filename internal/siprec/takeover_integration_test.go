// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package siprec

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// A call whose relay session was restored from the session database (docs/SIPREC.md, "After a takeover"): recording it must work, and must neither use up the
// media ports nor change the audio of the call, which is an emergency call.

const sdesKey = "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\n"

// a call of the rig: its two endpoints, and the relay's ports for them.
type rigCall struct {
	id               string
	caller, callee   *net.UDPConn
	forCaller        int // where the caller sends
	forCallee        int // where the callee sends
	callerIsSecure   bool
	at               net.IP // the address of the relay (nil: 127.0.0.1)
	pt               byte   // the payload type of the packets
	sentA, sentB     int
	lastAtA, lastAtB int
}

// newRigCall sets a call up. secure: the caller's side is SRTP, the callee's is plain, as between a TLS trunk and one that is not.
func newRigCall(t *testing.T, ng *relay.Client, id string, secure bool) *rigCall {
	t.Helper()
	c := &rigCall{id: id, caller: udp(t), callee: udp(t), callerIsSecure: secure, lastAtA: -1, lastAtB: -1}
	offer := map[string]any{"command": "offer", "call-id": id, "from-tag": "ft", "ICE": "remove", "sdp": sdpFor(port(c.caller))}
	if secure {
		offer["sdp"] = strings.Replace(sdpFor(port(c.caller)), "RTP/AVP", "RTP/SAVP", 1) + sdesKey
		offer["transport-protocol"] = "RTP/AVP"
	}
	off, err := ng.Do(context.Background(), offer)
	if err != nil {
		t.Fatal(err)
	}
	ans, err := ng.Do(context.Background(), map[string]any{"command": "answer", "call-id": id, "from-tag": "ft", "to-tag": "tt", "ICE": "remove", "sdp": sdpFor(port(c.callee))})
	if err != nil {
		t.Fatal(err)
	}
	c.forCallee, c.forCaller = relayPorts(t, str(off, "sdp"))[0], relayPorts(t, str(ans, "sdp"))[0]
	return c
}

func (c *rigCall) request() Request {
	return Request{CallID: c.id, FromTag: "ft", ToTag: "tt", Caller: "sip:+15551230001@carrier.example", Callee: "sip:911@psap.example", Emergency: true, DialogEmergency: true}
}

func send(c *net.UDPConn, p []byte, to int) { sendTo(c, p, nil, to) }

func sendTo(c *net.UDPConn, p []byte, at net.IP, to int) {
	if at == nil {
		at = net.IPv4(127, 0, 0, 1)
	}
	_, _ = c.WriteToUDP(p, &net.UDPAddr{IP: at, Port: to})
}

func (c *rigCall) packet(seq int, payload byte) []byte {
	p := rtp(seq, payload)
	p[1] = p[1]&0x80 | c.pt
	return p
}

// talk sends n packets each way at a packet every 5 ms. A caller with SRTP only listens: the rig has no cipher.
func (c *rigCall) talk(n int) {
	for i := 0; i < n; i++ {
		if !c.callerIsSecure {
			sendTo(c.caller, c.packet(c.sentA, 0xA1), c.at, c.forCaller)
			c.sentA++
		}
		sendTo(c.callee, c.packet(c.sentB, 0xB2), c.at, c.forCallee)
		c.sentB++
		time.Sleep(5 * time.Millisecond)
	}
}

// heard reads what came to a socket, and says how it differs from every packet sent, once and in order, in the clear or encrypted.
func heard(t *testing.T, who string, conn *net.UDPConn, last *int, sent int, payload byte, secure bool) {
	t.Helper()
	buf := make([]byte, 2048)
	for *last < sent-1 {
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("%s: packet %d of %d did not come: %v", who, *last+1, sent, err)
		}
		if seq := int(buf[2])<<8 | int(buf[3]); seq != *last+1 {
			t.Fatalf("%s: packet %d after packet %d", who, seq, *last)
		}
		*last++
		clear := n == 172 && buf[12] == payload && buf[171] == payload
		if secure == clear || secure && n != 182 {
			t.Fatalf("%s: packet %d (%d bytes): in the clear %v, but the side is SRTP: %v", who, *last, n, clear, secure)
		}
	}
}

// intact checks that all the audio sent so far came to the other side as it should.
func (c *rigCall) intact(t *testing.T) {
	t.Helper()
	heard(t, c.id+": the caller", c.caller, &c.lastAtA, c.sentB, 0xB2, c.callerIsSecure)
	if !c.callerIsSecure {
		heard(t, c.id+": the callee", c.callee, &c.lastAtB, c.sentA, 0xA1, false)
	}
}

// takenOver sets two calls up on node 1, lets them talk, and gives them to node 2 by the death of node 1.
func takenOver(t *testing.T, before func(ng *relay.Client, calls []*rigCall)) (*relay.Client, []*rigCall) {
	t.Helper()
	sessionDB(t)
	ng, kill, _ := node(t, 1)
	calls := []*rigCall{newRigCall(t, ng, "plain", false), newRigCall(t, ng, "secure", true)}
	for _, c := range calls {
		c.talk(10)
		c.intact(t)
	}
	if before != nil {
		before(ng, calls)
	}
	time.Sleep(500 * time.Millisecond) // the copies are written
	kill()
	ng, _, _ = node(t, 2)
	for _, c := range calls {
		// the takeover itself: SRTP and the sequence go on
		c.talk(10)
		c.intact(t)
	}
	return ng, calls
}

func rigService(ng *relay.Client, server string) *Service {
	return &Service{Group: Group{Servers: []string{server}, Mode: ModeActiveStandby, Alarm: func(string) {}, Dialer: &UDPDialer{Media: rigMedia(ng), Local: "127.0.0.1:0", FromURI: "sip:siprec@127.0.0.1",
		Timeout: 5 * time.Second, URI: func(s string) string { return "sip:" + s }}}}
}

// A recording that fails after a takeover leaves the relay with the ports it had, however often it is tried, and the audio of the call as it was.
func TestFailedRecordingsAfterATakeoverLeaveThePortsAndTheAudio(t *testing.T) {
	if !rig(t) {
		return
	}
	ng, calls := takenOver(t, nil)
	svc := rigService(ng, newRecorder(t, "486 Busy Here").addr)
	before := ports(t)
	const tries = 25
	for _, c := range calls {
		for i := 0; i < tries; i++ {
			if st, err := svc.Start(context.Background(), c.request()); err != nil || st.Recording {
				t.Fatalf("%+v %v: %v", st, err, st.why)
			}
			c.talk(1)
		}
	}
	if after := ports(t); after != before {
		t.Errorf("%d failed tries: the relay had %d ports and has %d", tries*len(calls), before, after)
	}
	for _, c := range calls {
		c.talk(20)
		c.intact(t)
	}
}

// A call that is up after a takeover is recorded, both sides of it, in the clear also where a side is encrypted, and not one packet of the call is lost, late or
// changed while the recording starts, stands and ends.
func TestACallTakenOverIsRecordedAndItsAudioIsNotTouched(t *testing.T) {
	if !rig(t) {
		return
	}
	ng, calls := takenOver(t, nil)
	for _, c := range calls {
		rec1, rec2 := udp(t), udp(t)
		addr, invites := recorderServer(t, rec1, rec2)
		svc := rigService(ng, addr)
		before := ports(t)

		done := make(chan struct{})
		go func() { defer close(done); c.talk(200) }()
		time.Sleep(200 * time.Millisecond)
		st, err := svc.Start(context.Background(), c.request())
		if err != nil || !st.Recording {
			t.Fatalf("%s is not recorded: %+v %v", c.id, st, err)
		}
		<-done
		c.intact(t)
		if inv := strings.Join(invites(), ""); strings.Count(inv, "m=audio") != 2 || strings.Count(inv, "a=sendonly") != 2 || strings.Count(inv, " RTP/AVP 0\r\n") != 2 {
			t.Fatalf("the recording server was offered\n%s", inv)
		}
		if !c.callerIsSecure && !expect(t, rec1, 0xA1, time.Second) {
			t.Errorf("%s: the caller is not recorded", c.id)
		}
		if !expect(t, rec2, 0xB2, time.Second) {
			t.Errorf("%s: the callee is not recorded", c.id)
		}
		if err := svc.Stop(context.Background(), c.id); err != nil {
			t.Fatal(err)
		}
		if after := ports(t); after != before {
			t.Errorf("%s: %d ports before the recording and %d after it", c.id, before, after)
		}
		c.talk(20)
		c.intact(t)
	}
}

// A wireless call: a codec with no fixed payload type is recorded after a takeover too, with the number and the parameters the signalling kept.
func TestAWirelessCallTakenOverIsRecorded(t *testing.T) {
	if !rig(t) {
		return
	}
	sessionDB(t)
	ng, kill, _ := node(t, 1)
	c := &rigCall{id: "wireless", caller: udp(t), callee: udp(t), pt: 104, lastAtA: -1, lastAtB: -1}
	sdp := func(conn *net.UDPConn) string {
		return strings.Replace(sdpFor(port(conn)), "RTP/AVP 0", "RTP/AVP 104", 1) + "a=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 octet-align=1\r\n"
	}
	off, err := ng.Do(context.Background(), map[string]any{"command": "offer", "call-id": c.id, "from-tag": "ft", "ICE": "remove", "sdp": sdp(c.caller)})
	if err != nil {
		t.Fatal(err)
	}
	ans, err := ng.Do(context.Background(), map[string]any{"command": "answer", "call-id": c.id, "from-tag": "ft", "to-tag": "tt", "ICE": "remove", "sdp": sdp(c.callee)})
	if err != nil {
		t.Fatal(err)
	}
	c.forCallee, c.forCaller = relayPorts(t, str(off, "sdp"))[0], relayPorts(t, str(ans, "sdp"))[0]
	c.talk(10)
	c.intact(t)
	time.Sleep(500 * time.Millisecond)
	kill()
	ng, _, _ = node(t, 2)
	c.talk(10)
	c.intact(t)
	rec1, rec2 := udp(t), udp(t)
	addr, invites := recorderServer(t, rec1, rec2)
	media := rigMedia(ng)
	kept := "104 AMR-WB/16000 octet-align=1"
	media.Codecs = func(context.Context, string) (CallCodecs, error) { return CallCodecs{Caller: kept, Callee: kept}, nil }
	svc := rigService(ng, addr)
	svc.Group.Dialer.(*UDPDialer).Media = media
	if st, err := svc.Start(context.Background(), c.request()); err != nil || !st.Recording {
		t.Fatalf("%+v %v: %v", st, err, st.why)
	}
	if inv := strings.Join(invites(), ""); strings.Count(inv, "a=fmtp:104 octet-align=1") != 2 {
		t.Fatalf("offered\n%s", inv)
	}
	c.talk(20)
	c.intact(t)
	for i, r := range []*net.UDPConn{rec1, rec2} {
		buf := make([]byte, 2048)
		_ = r.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := r.ReadFromUDP(buf)
		if want := []byte{0xA1, 0xB2}[i]; err != nil || n != 172 || buf[1]&0x7f != 104 || buf[12] != want {
			t.Errorf("side %d: %d bytes, %v, payload type %d", i, n, err, buf[1]&0x7f)
		}
	}
}

// The call goes to another codec, by a re-INVITE and then without a word, while it is recorded after a takeover: the recording server was offered every codec there is,
// and gets the packets with their numbers. A recording that starts after the change is offered what the call has now, though the relay names the codec it saw most.
func TestACallTakenOverThatChangesItsCodecStaysRecorded(t *testing.T) {
	if !rig(t) {
		return
	}
	sessionDB(t)
	ng, kill, _ := node(t, 1)
	c := &rigCall{id: "codecs", caller: udp(t), callee: udp(t), pt: 104, lastAtA: -1, lastAtB: -1}
	const attrs = "a=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 octet-align=1\r\na=rtpmap:96 AMR/8000\r\n"
	negotiate := func(formats, attrs string) {
		t.Helper()
		sdp := func(conn *net.UDPConn) string {
			return strings.Replace(sdpFor(port(conn)), "RTP/AVP 0", "RTP/AVP "+formats, 1) + attrs
		}
		cmd := map[string]any{"command": "offer", "call-id": c.id, "from-tag": "ft", "ICE": "remove", "sdp": sdp(c.caller)}
		if c.forCaller != 0 {
			cmd["to-tag"] = "tt"
		}
		off, err := ng.Do(context.Background(), cmd)
		if err != nil {
			t.Fatal(err)
		}
		ans, err := ng.Do(context.Background(), map[string]any{"command": "answer", "call-id": c.id, "from-tag": "ft", "to-tag": "tt", "ICE": "remove", "sdp": sdp(c.callee)})
		if err != nil {
			t.Fatal(err)
		}
		c.forCallee, c.forCaller = relayPorts(t, str(off, "sdp"))[0], relayPorts(t, str(ans, "sdp"))[0]
	}
	negotiate("104 96 0 8", attrs)
	c.talk(10)
	c.intact(t)
	time.Sleep(500 * time.Millisecond)
	kill()
	ng, _, _ = node(t, 2)
	c.talk(40)
	c.intact(t)
	kept := "104 AMR-WB/16000 octet-align=1|96 AMR/8000|0 PCMU/8000|8 PCMA/8000"
	rec1, rec2 := udp(t), udp(t)
	start := func(offered string) *Service {
		t.Helper()
		addr, invites := recorderServer(t, rec1, rec2)
		media := rigMedia(ng)
		media.Codecs = func(context.Context, string) (CallCodecs, error) { return CallCodecs{Caller: kept, Callee: kept}, nil }
		svc := rigService(ng, addr)
		svc.Group.Dialer.(*UDPDialer).Media = media
		st, err := svc.Start(context.Background(), c.request())
		if errors.Is(err, ErrNoAudio) {
			// the relay names no codec of this call: the first look cannot tell audio from the packets of before, the next one can (the watcher tries again)
			c.talk(2 * heardUnnamed)
			time.Sleep(lookApart)
			st, err = svc.Start(context.Background(), c.request())
		}
		if err != nil || !st.Recording {
			t.Fatalf("%+v %v: %v", st, err, st.why)
		}
		if inv := strings.Join(invites(), ""); strings.Count(inv, " RTP/AVP "+offered+"\r\n") != 2 {
			t.Fatalf("offered\n%s", inv)
		}
		return svc
	}
	recorded := func(when string, pt byte) {
		t.Helper()
		c.pt = pt
		drain(rec1)
		drain(rec2)
		c.talk(10)
		c.intact(t)
		for i, r := range []*net.UDPConn{rec1, rec2} {
			buf := make([]byte, 2048)
			for k := 0; k < 10; k++ {
				_ = r.SetReadDeadline(time.Now().Add(time.Second))
				n, _, err := r.ReadFromUDP(buf)
				if want := []byte{0xA1, 0xB2}[i]; err != nil || n != 172 || buf[1]&0x7f != pt || buf[12] != want {
					t.Fatalf("%s, side %d: packet %d has %d bytes and the payload type %d, %v", when, i, k, n, buf[1]&0x7f, err)
				}
			}
		}
	}
	svc := start("104 96 0 8")
	recorded("as it was", 104)
	recorded("without a word", 96)
	recorded("without a word, to a fixed number", 0)
	negotiate("8", "")
	recorded("negotiated again", 8)
	if err := svc.Stop(context.Background(), c.id); err != nil {
		t.Fatal(err)
	}
	c.talk(5)
	c.intact(t)
	kept = "8 PCMA/8000" // the relay still names AMR-WB
	start("8")
	recorded("recorded after the change", 8)
}

// The calls of the lab: they ended while their node lost its power, so their BYE was lost and their dialogs stand on the other node. No try makes a port. A call that
// was only silent is recorded when it speaks.
func TestACallThatIsSilentSinceTheTakeoverTakesNoPorts(t *testing.T) {
	if !rig(t) {
		return
	}
	sessionDB(t)
	ng, kill, _ := node(t, 1)
	c := newRigCall(t, ng, "silent", false)
	c.talk(10)
	c.intact(t)
	time.Sleep(500 * time.Millisecond)
	kill()
	ng, _, _ = node(t, 2)
	rec1, rec2 := udp(t), udp(t)
	addr, _ := recorderServer(t, rec1, rec2)
	svc := rigService(ng, addr)
	before := ports(t)
	for i := 0; i < 100; i++ {
		if st, err := svc.Start(context.Background(), c.request()); !errors.Is(err, ErrNoAudio) {
			t.Fatalf("%+v %v: %v", st, err, st.why)
		}
	}
	if after := ports(t); after != before || svc.Stats().Unrecorded != 0 {
		t.Fatalf("%d ports before 100 looks and %d after, %+v", before, after, svc.Stats())
	}
	c.talk(10)
	if st, err := svc.Start(context.Background(), c.request()); err != nil || !st.Recording {
		t.Fatalf("not recorded when it speaks: %+v %v", st, err)
	}
	c.talk(10)
	c.intact(t)
	if !expect(t, rec1, 0xA1, time.Second) || !expect(t, rec2, 0xB2, time.Second) {
		t.Error("a side is not recorded")
	}
}

// The recording that stood when the active node died: the relay that takes over goes on sending its copy. It ends when the new recording stands, and not before.
func TestTheCopyOfTheOldNodeEndsWhenTheNewRecordingStands(t *testing.T) {
	if !rig(t) {
		return
	}
	old1, old2 := udp(t), udp(t)
	addr, _ := recorderServer(t, old1, old2)
	bare := 0
	ng, calls := takenOver(t, func(ng *relay.Client, calls []*rigCall) {
		bare = ports(t)
		for _, c := range calls {
			svc := rigService(ng, addr)
			if st, err := svc.Start(context.Background(), c.request()); err != nil || !st.Recording {
				t.Fatalf("%+v %v: %v", st, err, st.why)
			}
		}
	})
	c := calls[0]
	refused := rigService(ng, newRecorder(t, "486 Busy Here").addr)
	if st, err := refused.Start(context.Background(), c.request()); err != nil || st.Recording {
		t.Fatalf("%+v %v: %v", st, err, st.why)
	}
	drain(old1)
	c.talk(5)
	c.intact(t)
	if !expect(t, old1, 0xA1, time.Second) {
		t.Fatal("the old copy ended though no recording replaced it")
	}
	for _, c := range calls {
		new1, new2 := udp(t), udp(t)
		addr, _ := recorderServer(t, new1, new2)
		if st, err := rigService(ng, addr).Start(context.Background(), c.request()); err != nil || !st.Recording {
			t.Fatalf("%+v %v: %v", st, err, st.why)
		}
		drain(old2)
		c.talk(10)
		c.intact(t)
		if !expect(t, new2, 0xB2, time.Second) {
			t.Errorf("%s: the new recording gets nothing", c.id)
		}
		if expect(t, old2, 0xB2, 300*time.Millisecond) {
			t.Errorf("%s: the old copy still runs beside the new one", c.id)
		}
	}
	// The relay does not free the ports of a leg it restored until the call ends (it does not restore which ports belong to it): those of one copy, once for each
	// takeover, not for each try.
	if got, want := ports(t), bare+2*portsOf(2)+2*portsOf(2); got != want {
		t.Errorf("%d ports, want %d: those of the calls, of the old copies and of the new", got, want)
	}
	for _, c := range calls {
		if _, err := ng.Do(context.Background(), map[string]any{"command": "delete", "call-id": c.id, "from-tag": "ft", "delete-delay": 0}); err != nil {
			t.Fatal(err)
		}
	}
	if got := ports(t); got != 0 {
		t.Errorf("%d ports are left after the calls", got)
	}
}

func drain(c *net.UDPConn) {
	buf := make([]byte, 2048)
	for {
		_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, _, err := c.ReadFromUDP(buf); err != nil {
			return
		}
	}
}

// The request that did the harm, on its own: why it is never sent for a session that may be a restored one. If this test fails after an upgrade of the relay, the
// relay restores what the request needs, and Subscriber may be made simpler.
func TestTheRelayCannotSubscribeToARestoredSession(t *testing.T) {
	if !rig(t) {
		return
	}
	ng, calls := takenOver(t, nil)
	before := ports(t)
	for i, more := range []map[string]any{{}, {"transport-protocol": "RTP/AVP"}} {
		cmd := map[string]any{"command": "subscribe request", "call-id": "secure", "from-tags": []any{"ft", "tt"}, "to-tag": "try" + strconv.Itoa(i)}
		for k, v := range more {
			cmd[k] = v
		}
		if _, err := ng.Do(context.Background(), cmd); err == nil || !strings.Contains(err.Error(), "Failed to create SDP") {
			t.Fatalf("%v: %v", more, err)
		}
	}
	if got := ports(t); got != before+2*portsOf(2) {
		t.Errorf("%d ports before two refused requests, %d after", before, got)
	}
	c := calls[1]
	c.talk(3)
	buf := make([]byte, 2048)
	_ = c.caller.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := c.caller.ReadFromUDP(buf)
	if err != nil || n != 172 || buf[12] != 0xB2 {
		t.Errorf("the SRTP side gets %d bytes, %v: the relay no longer sends it the audio in the clear after the request", n, err)
	}
}
