// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeSBC speaks to the trunk side from the address the generator takes for the SBC's.
func fakeSBC(t *testing.T, g *generator) *net.UDPConn {
	t.Helper()
	c, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)), net.UDPAddrFromAddrPort(g.trunkAddr()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func offer(callID, media string) []byte {
	sdp := "v=0\r\nc=IN IP4 " + media + "\r\nm=audio 4000 RTP/AVP 0\r\n"
	return []byte("INVITE sip:1@h SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK" + callID + "\r\nFrom: <sip:a@h>;tag=1\r\nTo: <sip:b@h>\r\nCall-ID: " + callID +
		"\r\nCSeq: 1 INVITE\r\nContact: <sip:a@h>\r\nContent-Type: application/sdp\r\nContent-Length: " + strconv.Itoa(len(sdp)) + "\r\n\r\n" + sdp)
}

func waitStatus(t *testing.T, c *net.UDPConn, status string) string {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [4000]byte
	for {
		n, err := c.Read(buf[:])
		if err != nil {
			t.Fatalf("no %s: %v", status, err)
		}
		if strings.HasPrefix(string(buf[:n]), "SIP/2.0 "+status) {
			return string(buf[:n])
		}
	}
}

// The SDP must not be able to aim the audio at a third party.
func TestAudioGoesOnlyToTheSBC(t *testing.T) {
	g, err := newGenerator(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	c := fakeSBC(t, g)
	_, _ = c.Write(offer("third", "192.0.2.99"))
	ok := waitStatus(t, c, "200")
	m, err := parseMessage([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("ACK sip:t SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bKack\r\nFrom: <sip:a@h>;tag=1\r\nTo: " + m.get("To") + "\r\nCall-ID: third\r\nCSeq: 1 ACK\r\n\r\n"))
	for end := time.Now().Add(time.Second); g.stats.unexpectedCount("media address that is not the SBC's") == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("audio to a third party was not refused")
		}
	}
}

func TestTheTrunkTakesNoMoreThanTwiceTheTarget(t *testing.T) {
	cfg := testConfig()
	cfg.Concurrent = 2
	g, err := newGenerator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	c := fakeSBC(t, g)
	for i := range 4 {
		_, _ = c.Write(offer("n"+strconv.Itoa(i), "127.0.0.1"))
		waitStatus(t, c, "200")
	}
	_, _ = c.Write(offer("over", "127.0.0.1"))
	waitStatus(t, c, "503")
	if g.stats.unexpectedCount("more calls at the trunk than twice the target") != 1 {
		t.Error("not counted")
	}
}

func TestBareLineBreaksAreNotEchoed(t *testing.T) {
	for _, in := range []string{
		"SIP/2.0 200 OK\r\nVia: a\r\n x\nX-Injected: y\r\nCall-ID: c\r\nCSeq: 1 INVITE\r\n\r\n",
		"SIP/2.0 200 OK\r\nVia: a\r\n x\ry\r\nCall-ID: c\r\nCSeq: 1 INVITE\r\n\r\n",
		"BYE sip:a\nX: y SIP/2.0\r\nVia: a\r\nFrom: f\r\nTo: t\r\nCall-ID: c\r\nCSeq: 1 BYE\r\n\r\n",
	} {
		if m, err := parseMessage([]byte(in)); err == nil {
			t.Errorf("%q parsed: %q", in, m.headers)
		}
	}
}

// No call is taken once the run winds down: a WaitGroup must not be added to while it is waited on.
func TestNoCallIsTakenWhileTheTrunkWindsDown(t *testing.T) {
	g, err := newGenerator(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	c := fakeSBC(t, g)
	_, _ = c.Write(offer("up", "127.0.0.1")) // never acknowledged: the winding down waits for it
	waitStatus(t, c, "200")
	done := make(chan struct{})
	go func() {
		g.endTrunkCalls()
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	_, _ = c.Write(offer("late", "127.0.0.1"))
	time.Sleep(200 * time.Millisecond)
	g.mu.Lock()
	_, taken := g.incoming["late"]
	g.mu.Unlock()
	if taken {
		t.Error("a call was taken while winding down")
	}
	<-done
}

func TestAudioFromStrangersDoesNotCount(t *testing.T) {
	s, err := openStream(loop, 1, netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(s.addr()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	var b [172]byte
	b[0] = 0x80
	binary.BigEndian.PutUint16(b[2:], 1)
	_, _ = c.Write(b[:])
	time.Sleep(100 * time.Millisecond)
	if got := s.close(); got.received != 0 || got.foreign != 1 {
		t.Errorf("%+v", got)
	}
}
