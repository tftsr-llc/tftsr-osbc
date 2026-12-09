// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/binary"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

var loop = netip.MustParseAddr("127.0.0.1")

func newTestStream(t *testing.T, ssrc uint32) *stream {
	t.Helper()
	s, err := openStream(loop, ssrc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.close() })
	return s
}

// Two streams send to each other: PCMU, 20 ms packets, sequence and timestamp advancing.
func TestStreamsExchangePacedRTP(t *testing.T) {
	p := newPacer(2)
	defer p.close()
	a, b := newTestStream(t, 11), newTestStream(t, 22)
	a.expectSSRC(22)
	b.expectSSRC(11)
	began := time.Now()
	p.start(a, b.addr())
	p.start(b, a.addr())
	time.Sleep(500 * time.Millisecond)
	a.stop()
	b.stop()
	// one packet each 20 ms for as long as the streams really ran: a slow machine runs them longer, never faster
	most := uint64(time.Since(began)/ptime) + 2 //nolint:gosec // time since is not negative
	time.Sleep(50 * time.Millisecond)
	as, bs := a.close(), b.close()
	if as.sent < 18 || as.sent > most {
		t.Errorf("sent %d packets in about 500 ms, want 18 to %d", as.sent, most)
	}
	if as.received != bs.sent || bs.received != as.sent {
		t.Errorf("a sent %d got %d, b sent %d got %d", as.sent, as.received, bs.sent, bs.received)
	}
	if as.foreign != 0 || as.duplicates != 0 {
		t.Errorf("%+v", as)
	}
}

func TestStreamWireFormat(t *testing.T) {
	p := newPacer(1)
	defer p.close()
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	s := newTestStream(t, 0xabcdef01)
	p.start(s, c.LocalAddr().(*net.UDPAddr).AddrPort())
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var pkt [2][500]byte
	for i := range pkt {
		n, from, err := c.ReadFromUDPAddrPort(pkt[i][:])
		if err != nil {
			t.Fatal(err)
		}
		if n != 172 || pkt[i][0] != 0x80 || pkt[i][1]&0x7f != 0 || binary.BigEndian.Uint32(pkt[i][8:]) != 0xabcdef01 || pkt[i][12] != 0xff {
			t.Fatalf("packet %d: n=%d % x", i, n, pkt[i][:16])
		}
		if from != s.addr() {
			t.Fatalf("sent from %v, advertised %v", from, s.addr())
		}
	}
	if d := binary.BigEndian.Uint16(pkt[1][2:]) - binary.BigEndian.Uint16(pkt[0][2:]); d != 1 {
		t.Errorf("sequence step %d", d)
	}
	if d := binary.BigEndian.Uint32(pkt[1][4:]) - binary.BigEndian.Uint32(pkt[0][4:]); d != 160 {
		t.Errorf("timestamp step %d", d)
	}
}

func TestStreamCountsForeignAndDuplicatePackets(t *testing.T) {
	s := newTestStream(t, 1)
	s.expectSSRC(7)
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(s.addr()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	send := func(ssrc uint32, seq uint16) {
		var b [172]byte
		b[0] = 0x80
		binary.BigEndian.PutUint16(b[2:], seq)
		binary.BigEndian.PutUint32(b[8:], ssrc)
		_, _ = c.Write(b[:])
	}
	send(7, 65534)
	send(7, 65535)
	send(7, 0) // wraps
	send(7, 65535)
	send(8, 1)
	_, _ = c.Write([]byte("junk"))
	time.Sleep(100 * time.Millisecond)
	got := s.close()
	if got.received != 3 || got.duplicates != 1 || got.foreign != 2 {
		t.Errorf("%+v", got)
	}
}

func TestSendingAPacketDoesNotAllocate(t *testing.T) {
	a, b := newTestStream(t, 1), newTestStream(t, 2)
	a.setDestination(b.addr())
	if n := testing.AllocsPerRun(200, func() { a.send() }); n != 0 {
		t.Errorf("%v allocations a packet", n)
	}
}

// A sender that could not keep its schedule says so, and does not send the backlog in a burst.
func TestPacerReportsFallingBehind(t *testing.T) {
	var h pacerHealth
	if h.due(5*time.Millisecond, 3) != true || h.late.Load() != 0 {
		t.Error("5 ms is on time")
	}
	if h.due(30*time.Millisecond, 3) != true || h.late.Load() != 3 {
		t.Error("30 ms late: sent, and counted late")
	}
	if h.due(500*time.Millisecond, 3) != false || h.skipped.Load() != 3 {
		t.Error("500 ms late: not sent, counted skipped")
	}
	if time.Duration(h.maxLag.Load()) != 500*time.Millisecond {
		t.Error("worst lag")
	}
}

// What is queued on the socket when a stream is closed has arrived, however late its reader gets to run: a stalled
// reader must not turn it into loss.
func TestCloseCountsWhatIsAlreadyQueued(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("close can only drain the socket on Linux and macOS")
	}
	s := newTestStream(t, 1)
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(s.addr()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	s.rmu.Lock() // the reader stops at its first packet
	for seq := range uint16(5) {
		var b [packetSize]byte
		b[0] = 0x80
		binary.BigEndian.PutUint16(b[2:], seq)
		if _, err := c.Write(b[:]); err != nil {
			t.Fatal(err)
		}
	}
	closed := make(chan streamStats)
	go func() { closed <- s.close() }()
	time.Sleep(100 * time.Millisecond) // well past what close gives the reader
	s.rmu.Unlock()
	if got := <-closed; got.received != 5 || got.foreign != 0 {
		t.Errorf("%+v", got)
	}
}
