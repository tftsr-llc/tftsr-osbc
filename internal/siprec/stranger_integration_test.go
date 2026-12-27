// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package siprec

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// Whoever finds the media ports of a recording must not get the audio by sending to them, and must not take it from the recording server: the relay sends a copy
// only where the recording server's description says. The relay learns the address of a far end from the packets that come unless it is told not to.

// spray sends to every port of a recording (RTP and RTCP) from a socket on the given address, while the call talks, and returns the socket.
func spray(t *testing.T, ip net.IP, legs []int, c *rigCall) *net.UDPConn {
	t.Helper()
	s, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	for i := 0; i < 20; i++ {
		for _, p := range legs {
			send(s, rtp(i, 0xEE), p)
			send(s, rtp(i, 0xEE), p+1)
		}
		c.talk(1)
	}
	return s
}

func gotNothing(t *testing.T, when string, s *net.UDPConn) {
	t.Helper()
	buf := make([]byte, 2048)
	_ = s.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, from, err := s.ReadFromUDP(buf); err == nil {
		t.Errorf("%s: a stranger at %s gets %d bytes of the recording from %s", when, s.LocalAddr(), n, from)
	}
}

func strangersGetNothing(t *testing.T, ng *relay.Client, c *rigCall, svc func(server string) *Service) {
	t.Helper()
	rec1, rec2 := udp(t), udp(t)
	addr, msgs := recorderServer(t, rec1, rec2)
	st, err := svc(addr).Start(context.Background(), c.request())
	if err != nil || !st.Recording {
		t.Fatalf("%+v %v: %v", st, err, st.why)
	}
	legs := relayPorts(t, strings.Join(msgs(), ""))
	if len(legs) != 2 {
		t.Fatalf("legs %v", legs)
	}
	same, other := net.IPv4(127, 0, 0, 1), net.IPv4(127, 0, 0, 9)
	round := func(when string) {
		t.Helper()
		s1, s2 := spray(t, same, legs, c), spray(t, other, legs, c)
		drain(rec1)
		drain(rec2)
		c.talk(20)
		c.intact(t)
		gotNothing(t, c.id+", "+when, s1)
		gotNothing(t, c.id+", "+when, s2)
		if !c.callerIsSecure && !expect(t, rec1, 0xA1, 500*time.Millisecond) || !expect(t, rec2, 0xB2, 500*time.Millisecond) {
			t.Errorf("%s, %s: the recording server gets nothing any more", c.id, when)
		}
	}
	round("right after the start")
	time.Sleep(3500 * time.Millisecond) // the relay settles on an address 3 s after the last command for the call
	round("later")
	// the recording server asks for its media elsewhere, which the client does not do; the stranger tries again
	srv, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = udp(t).WriteToUDP([]byte("REINVITE "+strings.Replace(sdpFor(9), "127.0.0.1", "127.0.0.9", 2)), srv)
	for end := time.Now().Add(3 * time.Second); !strings.Contains(strings.Join(msgs(), ""), "488"); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the re-INVITE of the recording server got no answer: %q", msgs())
		}
	}
	round("after a re-INVITE of the recording server")
	if !c.callerIsSecure {
		// the call itself is negotiated again
		for _, x := range []struct{ cmd, sdp string }{{"offer", sdpFor(port(c.caller))}, {"answer", sdpFor(port(c.callee))}} {
			if _, err := ng.Do(context.Background(), map[string]any{"command": x.cmd, "call-id": c.id, "from-tag": "ft", "to-tag": "tt", "ICE": "remove", "sdp": x.sdp}); err != nil {
				t.Fatal(err)
			}
		}
		round("after a re-INVITE of the call")
	}
}

func TestAStrangerGetsNothingOfARecording(t *testing.T) {
	if !rig(t) {
		return
	}
	ng, _, _ := node(t, 0)
	c := newRigCall(t, ng, "single", false)
	c.talk(5)
	c.intact(t)
	strangersGetNothing(t, ng, c, func(server string) *Service {
		svc := rigService(ng, server)
		svc.Group.Dialer.(*UDPDialer).Media = &Subscriber{Client: ng}
		return svc
	})
}

func TestAStrangerGetsNothingOfARecordingAfterATakeover(t *testing.T) {
	if !rig(t) {
		return
	}
	ng, calls := takenOver(t, nil)
	for _, c := range calls {
		strangersGetNothing(t, ng, c, func(server string) *Service { return rigService(ng, server) })
	}
}

// An administrator ends the recording of a call whose recording the other node had begun: what that node's relay still sends ends too.
func TestAnAdministratorsEndAfterATakeoverEndsTheOldCopy(t *testing.T) {
	if !rig(t) {
		return
	}
	rec1, rec2 := udp(t), udp(t)
	addr, _ := recorderServer(t, rec1, rec2)
	ng, calls := takenOver(t, func(ng *relay.Client, calls []*rigCall) {
		for _, c := range calls[:1] {
			if st, err := rigService(ng, addr).Start(context.Background(), c.request()); err != nil || !st.Recording {
				t.Fatalf("%+v %v", st, err)
			}
		}
	})
	c := calls[0]
	drain(rec2)
	c.talk(5)
	if !expect(t, rec2, 0xB2, time.Second) {
		t.Fatal("the old copy does not run: the test shows nothing")
	}
	svc := rigService(ng, addr)
	ctl := &Control{Svc: svc, Find: func(string) (Request, error) { return c.request(), nil }, EndCopies: rigMedia(ng).EndCopies}
	w := do(ctl, http.MethodDelete, "/v1/recordings/"+c.id, "")
	if w.Code != http.StatusNoContent || !svc.Held(c.id) {
		t.Fatalf("%d %s, held %v", w.Code, w.Body, svc.Held(c.id))
	}
	drain(rec2)
	c.talk(20)
	c.intact(t)
	if expect(t, rec2, 0xB2, 300*time.Millisecond) {
		t.Error("the old copy still runs after the administrator ended the recording")
	}
}

// A call that ends while its recording is being made leaves nothing at the relay, though a leg made for a call that is not there makes one.
func TestACallThatEndsWhileItsRecordingIsMadeLeavesNoSession(t *testing.T) {
	if !rig(t) {
		return
	}
	ng, calls := takenOver(t, nil)
	left := func() int {
		m, err := ng.Do(context.Background(), map[string]any{"command": "list", "limit": 32})
		if err != nil {
			t.Fatal(err)
		}
		l, _ := m["calls"].([]any)
		return len(l)
	}
	sessions, before := left(), ports(t)
	med := rigMedia(ng)
	leg := legCodec{name: "PCMU/8000", audio: fixedCodecs[:1]}
	// it ended before the legs were made
	st := &copyState{from: []string{"ft", "tt"}, codec: []legCodec{leg, leg}}
	if _, err := med.subscribeLegs(context.Background(), "ended", st); err == nil {
		t.Error("a call that is not there is offered to a recording server")
	}
	if left() != sessions || ports(t) != before {
		t.Errorf("%d sessions and %d ports, before %d and %d", left(), ports(t), sessions, before)
	}
	// it ends before the recording server has answered, and the answer makes no session either
	c := calls[0]
	sub, err := med.Subscribe(context.Background(), c.id, []string{"ft", "tt"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ng.Do(context.Background(), map[string]any{"command": "delete", "call-id": c.id, "from-tag": "ft", "delete-delay": 0}); err != nil {
		t.Fatal(err)
	}
	if err := med.Answer(context.Background(), c.id, sub.Tag, sdpFor(30000)+"m=audio 30002 RTP/AVP 0\r\n"); err == nil {
		t.Error("the answer for a call that ended is a success")
	}
	_ = med.Unsubscribe(context.Background(), c.id, sub.Tag)
	if left() != sessions-1 || len(med.owed) != 0 {
		t.Errorf("%d sessions, want %d; %d legs owed", left(), sessions-1, len(med.owed))
	}
	calls[1].talk(10)
	calls[1].intact(t)
}

// The list that says a call was set up here may be wrong (a standby that lost the word about its role). A session that was restored is then still not sent the
// request that takes the encryption off its audio.
func TestAWrongWordAboutWhereACallWasSetUpDoesItNoHarm(t *testing.T) {
	if !rig(t) {
		return
	}
	sessionDB(t)
	ng, kill, _ := node(t, 1)
	// the caller's side is SRTP, and the codec one with no fixed number
	c := &rigCall{id: "secure-wireless", caller: udp(t), callee: udp(t), pt: 104, callerIsSecure: true, lastAtA: -1, lastAtB: -1}
	sdp := func(conn *net.UDPConn) string {
		return strings.Replace(sdpFor(port(conn)), "RTP/AVP 0", "RTP/AVP 104", 1) + "a=rtpmap:104 AMR-WB/16000\r\n"
	}
	off, err := ng.Do(context.Background(), map[string]any{"command": "offer", "call-id": c.id, "from-tag": "ft", "ICE": "remove", "transport-protocol": "RTP/AVP", "sdp": strings.Replace(sdp(c.caller), "RTP/AVP", "RTP/SAVP", 1) + sdesKey})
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
	before := ports(t)
	med := rigMedia(ng)
	med.Fresh = func(string) bool { return true }
	if _, err := med.Subscribe(context.Background(), c.id, []string{"ft", "tt"}); !errors.Is(err, ErrMedia) {
		t.Errorf("%v: a call whose codec is not known is not recorded", err)
	}
	if got := ports(t); got != before {
		t.Errorf("%d ports, before %d", got, before)
	}
	c.talk(10)
	c.intact(t)
}
