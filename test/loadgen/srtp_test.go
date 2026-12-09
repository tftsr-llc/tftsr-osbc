// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// testKey is the master key and salt of RFC 3711 B.3, which libsrtp's own known-answer test uses too.
func testKey(t testing.TB) (k srtpKey) {
	copy(k[:], unhex(t, "E1F97A0D3E018BE0D64FA32C06DE4139 0EC675AD498AFEEBB6960B3AABE6"))
	return k
}

// RFC 3711 appendix B.3.
func TestSRTPKeyDerivation(t *testing.T) {
	enc, auth, salt := deriveSessionKeys(testKey(t))
	for name, c := range map[string][2][]byte{
		"cipher key": {enc[:], unhex(t, "C61E7A93744F39EE10734AFE3FF7A087")},
		"salt":       {salt[:], unhex(t, "30CBBC08863D8C85D49DB34A9AE1")},
		"auth key":   {auth[:], unhex(t, "CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4")},
	} {
		if !bytes.Equal(c[0], c[1]) {
			t.Errorf("%s: %X, want %X", name, c[0], c[1])
		}
	}
}

// libsrtp's srtp_validate vector: a whole protected packet, so cipher, IV, tag and rollover counter must all agree with
// another implementation.
func TestSRTPMatchesTheKnownAnswerPacket(t *testing.T) {
	plain := unhex(t, "800f1234 decafbad cafebabe abababab abababab abababab abababab")
	want := unhex(t, "800f1234 decafbad cafebabe 4e55dc4c e79978d8 8ca4d215 949d2402 b78d6acc 99ea179b8dbb")
	for _, suite := range []*srtpSuite{suiteSHA1_80, suiteSHA1_32} {
		pkt := make([]byte, 64)
		copy(pkt, plain)
		n := newSRTPContext(testKey(t), suite).seal(pkt, len(plain))
		// the shorter tag is the longer one cut off
		w := want[:len(plain)+suite.tagLen]
		if !bytes.Equal(pkt[:n], w) {
			t.Fatalf("%s: %x, want %x", suite.name, pkt[:n], w)
		}
		m, ok := newSRTPContext(testKey(t), suite).open(pkt[:n])
		if !ok || !bytes.Equal(pkt[:m], plain) {
			t.Fatalf("%s: open %v %x", suite.name, ok, pkt[:m])
		}
	}
}

func rtpPacket(seq uint16) []byte {
	b := make([]byte, packetSize+maxTag)
	b[0] = 0x80
	binary.BigEndian.PutUint16(b[2:], seq)
	binary.BigEndian.PutUint32(b[8:], 0x01020304)
	for i := 12; i < packetSize; i++ {
		b[i] = silence
	}
	return b
}

func TestSRTPRefusesWhatWasNotProtectedWithItsKey(t *testing.T) {
	var other srtpKey
	other[0] = 1
	good := rtpPacket(7)
	n := newSRTPContext(testKey(t), suiteSHA1_80).seal(good, packetSize)
	for name, spoil := range map[string]func([]byte) []byte{
		"payload bit":  func(b []byte) []byte { b[20] ^= 1; return b },
		"header bit":   func(b []byte) []byte { b[1] ^= 1; return b },
		"tag bit":      func(b []byte) []byte { b[len(b)-1] ^= 1; return b },
		"cut short":    func(b []byte) []byte { return b[:len(b)-1] },
		"only header":  func(b []byte) []byte { return b[:12] },
		"nothing":      func(b []byte) []byte { return b[:0] },
		"csrc overrun": func(b []byte) []byte { b[0] |= 0x0f; return b[:30] },
		"ext overrun":  func(b []byte) []byte { b[0] |= 0x10; b[14], b[15] = 0xff, 0xff; return b },
		"short ext":    func(b []byte) []byte { b[0] |= 0x10; return b[:23] },
		"plain packet": func([]byte) []byte { return rtpPacket(7)[:packetSize] },
	} {
		b := spoil(bytes.Clone(good[:n]))
		if _, ok := newSRTPContext(testKey(t), suiteSHA1_80).open(b); ok {
			t.Errorf("%s accepted", name)
		}
	}
	if _, ok := newSRTPContext(other, suiteSHA1_80).open(bytes.Clone(good[:n])); ok {
		t.Error("another key accepted")
	}
}

// The sequence number is 16 bits: both ends must count its wraps (RFC 3711 3.3.1), also with packets out of order
// around the wrap, and a packet that fails must not move the receiver's count.
func TestSRTPRolloverCounter(t *testing.T) {
	tx, rx := newSRTPContext(testKey(t), suiteSHA1_80), newSRTPContext(testKey(t), suiteSHA1_80)
	var wire [][]byte
	for i := 0; i < 70000; i++ {
		p := rtpPacket(uint16(65000 + i)) //nolint:gosec // wrapping is the point
		n := tx.seal(p, packetSize)
		wire = append(wire, p[:n])
	}
	// the first wrap is after 536 packets: swap two around it, and drop a stretch
	wire[535], wire[537] = wire[537], wire[535]
	forged := rtpPacket(30000)[:packetSize+10]
	for i, p := range wire {
		if i > 1000 && i < 20000 {
			continue
		}
		if i == 600 {
			if _, ok := rx.open(bytes.Clone(forged)); ok {
				t.Fatal("forged packet accepted")
			}
		}
		if _, ok := rx.open(bytes.Clone(p)); !ok {
			t.Fatalf("packet %d (seq %d) refused", i, binary.BigEndian.Uint16(p[2:]))
		}
	}
	if rx.roc != 2 || tx.roc != 2 {
		t.Errorf("rollover counters %d, %d", tx.roc, rx.roc)
	}
}

func TestSRTPDoesNotAllocate(t *testing.T) {
	tx, rx := newSRTPContext(testKey(t), suiteSHA1_80), newSRTPContext(testKey(t), suiteSHA1_80)
	p := rtpPacket(0)
	seq := uint16(0)
	round := func() {
		p[0], p[1] = 0x80, 0
		binary.BigEndian.PutUint16(p[2:], seq)
		seq++
		n := tx.seal(p, packetSize)
		if _, ok := rx.open(p[:n]); !ok {
			t.Fatal("refused")
		}
	}
	round() // the MAC saves its keyed state on first use
	round()
	if n := testing.AllocsPerRun(500, round); n != 0 {
		t.Errorf("%v allocations a packet", n)
	}
}

func TestSendingAnSRTPPacketDoesNotAllocate(t *testing.T) {
	a, b := newTestStream(t, 1), newTestStream(t, 2)
	a.protect(testKey(t), suiteSHA1_80)
	b.verify(testKey(t), suiteSHA1_80)
	a.setDestination(b.addr())
	a.send()
	a.send()
	if n := testing.AllocsPerRun(200, func() { a.send() }); n != 0 {
		t.Errorf("%v allocations a packet", n)
	}
}

// On the wire it is SRTP: 160 bytes of audio that are not the silence, and a tag. The receiver gives the audio back.
func TestStreamsExchangeSRTP(t *testing.T) {
	p := newPacer(2)
	defer p.close()
	other := testKey(t)
	other[3] ^= 0xff
	a, b := newTestStream(t, 11), newTestStream(t, 22)
	a.protect(testKey(t), suiteSHA1_80)
	b.verify(testKey(t), suiteSHA1_80)
	b.protect(other, suiteSHA1_32)
	a.verify(other, suiteSHA1_32)
	p.start(a, b.addr())
	p.start(b, a.addr())
	time.Sleep(300 * time.Millisecond)
	a.stop()
	b.stop()
	time.Sleep(50 * time.Millisecond)
	as, bs := a.close(), b.close()
	if as.sent < 10 || as.received != bs.sent || bs.received != as.sent || as.authFailures != 0 || bs.authFailures != 0 {
		t.Errorf("a %+v b %+v", as, bs)
	}

	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	s := newTestStream(t, 5)
	s.protect(testKey(t), suiteSHA1_80)
	s.setDestination(c.LocalAddr().(*net.UDPAddr).AddrPort())
	s.send()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [500]byte
	n, _, err := c.ReadFromUDPAddrPort(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	if n != packetSize+10 || bytes.Count(buf[12:packetSize], []byte{silence}) > 20 {
		t.Fatalf("not encrypted: n=%d % x", n, buf[:32])
	}
}

// A packet that does not authenticate is neither received nor foreign: it is counted on its own, and one that arrives
// before there is a key to check it with counts the same.
func TestStreamCountsAuthenticationFailures(t *testing.T) {
	s := newTestStream(t, 1)
	s.requireSRTP()
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(s.addr()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	tx := newSRTPContext(testKey(t), suiteSHA1_80)
	send := func(seq uint16, spoil bool) {
		p := rtpPacket(seq)
		n := tx.seal(p, packetSize)
		if spoil {
			p[40] ^= 1
		}
		_, _ = c.Write(p[:n])
	}
	send(1, false) // no key yet
	time.Sleep(50 * time.Millisecond)
	s.verify(testKey(t), suiteSHA1_80)
	send(2, false)
	send(3, true)
	send(4, false)
	_, _ = c.Write(rtpPacket(5)[:packetSize]) // plain RTP
	time.Sleep(100 * time.Millisecond)
	got := s.close()
	if got.received != 2 || got.authFailures != 3 || got.foreign != 0 {
		t.Errorf("%+v", got)
	}
}

func TestSDPCrypto(t *testing.T) {
	ap := netip.MustParseAddrPort("192.0.2.1:4000")
	k := testKey(t)
	body := buildSDP(ap, sdpCrypto{tag: 1, suite: suiteSHA1_80, key: k})
	if !strings.Contains(string(body), "m=audio 4000 RTP/SAVP 0\r\n") || !strings.Contains(string(body), "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:4fl6DT4Bi+DWT6MsBt5BOQ7Gda1Jiv7rtpYLOqvm\r\n") {
		t.Fatalf("%s", body)
	}
	savp, got := audioCrypto(body)
	if !savp || len(got) != 1 || got[0] != (sdpCrypto{tag: 1, suite: suiteSHA1_80, key: k}) {
		t.Fatalf("%v %+v", savp, got)
	}
	if savp, got := audioCrypto(buildSDP(ap)); savp || len(got) != 0 {
		t.Fatalf("plain: %v %+v", savp, got)
	}
	// what RTPEngine offers a far end: other suites around the two the generator knows; and lines it cannot use
	inline := "inline:4fl6DT4Bi+DWT6MsBt5BOQ7Gda1Jiv7rtpYLOqvm"
	offer := "v=0\r\nm=video 2 RTP/SAVP 96\r\na=crypto:9 AES_CM_128_HMAC_SHA1_80 " + inline + "\r\n" +
		"m=audio 4000 RTP/SAVP 0\r\n" +
		"a=crypto:2 AEAD_AES_256_GCM inline:c2hvcnQ\r\n" +
		"a=crypto:3 AES_CM_128_HMAC_SHA1_80 " + inline + " UNENCRYPTED_SRTP\r\n" +
		"a=crypto:4 AES_CM_128_HMAC_SHA1_80 " + inline + "|2^31|1:4\r\n" +
		"a=crypto:5 AES_CM_128_HMAC_SHA1_80 inline:dG9vc2hvcnQ\r\n" +
		"a=crypto:x AES_CM_128_HMAC_SHA1_80 " + inline + "\r\n" +
		"a=crypto:6 AES_CM_128_HMAC_SHA1_80\r\n" +
		"a=crypto:1 AES_CM_128_HMAC_SHA1_80 " + inline + "|2^31\r\n" +
		"a=crypto:7 AES_CM_128_HMAC_SHA1_32 " + inline + "\r\n" +
		"m=image 5 udptl t38\r\na=crypto:8 AES_CM_128_HMAC_SHA1_32 " + inline + "\r\n"
	savp, got = audioCrypto([]byte(offer))
	if !savp || len(got) != 2 || got[0].tag != 1 || got[0].suite != suiteSHA1_80 || got[1].tag != 7 || got[1].suite != suiteSHA1_32 {
		t.Fatalf("%v %+v", savp, got)
	}
}

func BenchmarkSRTPProtect(b *testing.B) {
	c := newSRTPContext(testKey(b), suiteSHA1_80)
	p := rtpPacket(0)
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		p[2], p[3] = byte(i>>8), byte(i)
		c.seal(p, packetSize)
	}
}

func BenchmarkSRTPUnprotect(b *testing.B) {
	c := newSRTPContext(testKey(b), suiteSHA1_80)
	p := rtpPacket(1)
	n := c.seal(p, packetSize)
	sealed := bytes.Clone(p[:n])
	rx := newSRTPContext(testKey(b), suiteSHA1_80)
	b.ReportAllocs()
	for b.Loop() {
		copy(p, sealed)
		if _, ok := rx.open(p[:n]); !ok {
			b.Fatal("refused")
		}
	}
}

// The whole send of one packet, system call included, to compare with BenchmarkSendRTP.
func benchmarkSend(b *testing.B, secure bool) {
	s, err := openStream(loop, 1)
	if err != nil {
		b.Fatal(err)
	}
	defer s.close()
	d, err := openStream(loop, 2)
	if err != nil {
		b.Fatal(err)
	}
	defer d.close()
	if secure {
		s.protect(testKey(b), suiteSHA1_80)
		d.verify(testKey(b), suiteSHA1_80)
	}
	s.setDestination(d.addr())
	b.ReportAllocs()
	for b.Loop() {
		s.send()
	}
}

func BenchmarkSendRTP(b *testing.B)  { benchmarkSend(b, false) }
func BenchmarkSendSRTP(b *testing.B) { benchmarkSend(b, true) }
