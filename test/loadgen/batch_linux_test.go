// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux && (amd64 || arm64)

package main

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// batchForTest needs CAP_NET_RAW (root in a container has it).
func batchForTest(t testing.TB, workers int) batcher {
	t.Helper()
	b, err := openBatch(loop, workers)
	if errors.Is(err, os.ErrPermission) {
		t.Skip("raw sockets need CAP_NET_RAW: " + err.Error())
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.close)
	return b
}

func batchStream(t testing.TB, b batcher, ssrc uint32, from ...netip.Addr) *stream {
	t.Helper()
	s, err := openStreamVia(b, loop, ssrc, from...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.close() })
	return s
}

func TestBatchStreamsExchangeEveryPacket(t *testing.T) {
	b := batchForTest(t, 2)
	p := newPacer(2, b)
	defer p.close()
	// more streams than one batch of one slot holds, so that a slot is sent in several system calls
	const pairs = 60
	var as, cs []*stream
	began := time.Now()
	for i := range pairs {
		a, c := batchStream(t, b, uint32(2*i+1), loop), batchStream(t, b, uint32(2*i+2), loop)
		a.expectSSRC(c.ssrc)
		c.expectSSRC(a.ssrc)
		as, cs = append(as, a), append(cs, c)
		p.start(a, c.addr())
		p.start(c, a.addr())
	}
	time.Sleep(500 * time.Millisecond)
	for i := range pairs {
		as[i].stop()
		cs[i].stop()
	}
	// one packet each 20 ms for as long as the streams really ran: a slow machine runs them longer, never faster
	most := uint64(time.Since(began)/ptime) + 2 //nolint:gosec // time since is not negative
	for i := range pairs {
		a, c := as[i].close(), cs[i].close()
		if a.sent < 18 || a.sent > most || a.received != c.sent || c.received != a.sent || a.foreign+a.duplicates+a.sendErrors+c.foreign != 0 {
			t.Fatalf("pair %d: %+v %+v", i, a, c)
		}
	}
	if n := b.drops(); n != 0 {
		t.Errorf("%d capture drops", n)
	}
}

// What leaves is what the socket path sends: from the advertised address, with a checksum the kernel accepts (an
// ordinary socket receives it).
func TestBatchWireFormat(t *testing.T) {
	b := batchForTest(t, 1)
	p := newPacer(1, b)
	defer p.close()
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	s := batchStream(t, b, 0xabcdef01)
	p.start(s, c.LocalAddr().(*net.UDPAddr).AddrPort())
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var pkt [2][500]byte
	for i := range pkt {
		n, from, err := c.ReadFromUDPAddrPort(pkt[i][:])
		if err != nil {
			t.Fatal(err)
		}
		if n != 172 || pkt[i][0] != 0x80 || binary.BigEndian.Uint32(pkt[i][8:]) != 0xabcdef01 || pkt[i][12] != 0xff || pkt[i][171] != 0xff {
			t.Fatalf("packet %d: n=%d % x", i, n, pkt[i][:16])
		}
		if from != s.addr() {
			t.Fatalf("sent from %v, advertised %v", from, s.addr())
		}
	}
	if d := binary.BigEndian.Uint16(pkt[1][2:]) - binary.BigEndian.Uint16(pkt[0][2:]); d != 1 {
		t.Errorf("sequence step %d", d)
	}
}

// Audio from an ordinary socket is judged as the socket path judges it; the call's own socket queues nothing (so its
// buffer never overflows) but holds the port.
func TestBatchReceiveAccounting(t *testing.T) {
	b := batchForTest(t, 2)
	s := batchStream(t, b, 1, loop)
	s.expectSSRC(7)
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(s.addr()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	send := func(ssrc uint32, seq uint16) {
		var p [172]byte
		p[0] = 0x80
		binary.BigEndian.PutUint16(p[2:], seq)
		binary.BigEndian.PutUint32(p[8:], ssrc)
		if _, err := c.Write(p[:]); err != nil {
			t.Fatal(err) // a refused port would show here as the ICMP error of the packet before
		}
		time.Sleep(time.Millisecond)
	}
	send(7, 65534)
	send(7, 65535)
	send(7, 0)
	send(7, 65535)
	send(8, 1)
	_, _ = c.Write([]byte("junk"))
	time.Sleep(100 * time.Millisecond)
	_ = s.conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if n, _, err := s.conn.ReadFromUDPAddrPort(make([]byte, 2048)); err == nil {
		t.Errorf("the call's socket queued %d bytes", n)
	}
	if got := s.close(); got.received != 3 || got.duplicates != 1 || got.foreign != 2 {
		t.Errorf("%+v", got)
	}
}

func TestBatchReceivesFromTheSBCOnly(t *testing.T) {
	b := batchForTest(t, 1)
	s := batchStream(t, b, 1, netip.MustParseAddr("192.0.2.1"))
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(s.addr()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	p := rtpPacket(1)
	_, _ = c.Write(p[:packetSize])
	time.Sleep(50 * time.Millisecond)
	if got := s.close(); got.received != 0 || got.foreign != 1 {
		t.Errorf("%+v", got)
	}
}

func TestBatchSendErrorsAreCounted(t *testing.T) {
	b := batchForTest(t, 1)
	bad, good, sink := batchStream(t, b, 1), batchStream(t, b, 2), batchStream(t, b, 3)
	bad.setDestination(netip.MustParseAddrPort("192.0.2.1:9")) // no way there from a loopback address
	good.setDestination(sink.addr())
	snd := b.sender(0)
	// the failing one first and in the middle: the packets after it must still go
	for range 3 {
		if kept := snd.send([]*stream{bad, good}); len(kept) != 2 {
			t.Fatalf("kept %d", len(kept))
		}
	}
	time.Sleep(50 * time.Millisecond)
	bs, gs, ss := bad.close(), good.close(), sink.close()
	if bs.sendErrors != 3 || len(bs.causes) != 1 || gs.causes != nil || bs.sent != 0 || gs.sent != 3 || gs.sendErrors != 0 || ss.received != 3 {
		t.Errorf("bad %+v good %+v sink %+v", bs, gs, ss)
	}
}

func TestBatchStoppedStreamsLeaveTheWheel(t *testing.T) {
	b := batchForTest(t, 1)
	a, c := batchStream(t, b, 1), batchStream(t, b, 2)
	a.setDestination(c.addr())
	c.setDestination(a.addr())
	a.stop()
	slot := []*stream{a, c}
	kept := b.sender(0).send(slot)
	if len(kept) != 1 || kept[0] != c {
		t.Fatalf("kept %v", kept)
	}
	time.Sleep(20 * time.Millisecond)
	if as, cs := a.close(), c.close(); as.sent != 0 || cs.sent != 1 || as.received != 1 {
		t.Errorf("%+v %+v", as, cs)
	}
}

func TestBatchSendAndReceiveDoNotAllocate(t *testing.T) {
	b := batchForTest(t, 1)
	a, c := batchStream(t, b, 1), batchStream(t, b, 2)
	a.protect(testKey(t), suiteSHA1_80)
	c.verify(testKey(t), suiteSHA1_80)
	a.setDestination(c.addr())
	snd := b.sender(0)
	slot := []*stream{a}
	for range 5 {
		slot = snd.send(slot)
	}
	// AllocsPerRun counts what every goroutine allocates, so the reader's work is in it
	if n := testing.AllocsPerRun(500, func() { slot = snd.send(slot) }); n >= 1 {
		t.Errorf("%v allocations a packet", n)
	}
	time.Sleep(50 * time.Millisecond)
	// this sends far faster than any run: what a full buffer lost must be in the drop counter, and nothing else lost
	got, sent, lost := c.close(), a.close().sent, b.drops()
	if got.received == 0 || got.received+lost != sent || got.authFailures != 0 {
		t.Errorf("sent %d, received %+v, capture drops %d", sent, got, lost)
	}
}

func TestBatchCallsComplete(t *testing.T) {
	batchForTest(t, 1)
	for _, mode := range []string{"", "both"} {
		cfg := testConfig()
		cfg.IO, cfg.SRTP, cfg.Calls, cfg.Hold = "batch", mode, 30, 500*time.Millisecond
		r := runTest(t, cfg)
		if r.Answered != 30 || r.Failed != 0 || r.SilentStreams != 0 || r.RTP.Received != r.RTP.Sent || r.RTP.Sent < 1000 || r.RTP.AuthFailures != 0 || !r.OK() {
			t.Fatalf("%q: %+v", mode, r)
		}
		if r.Generator.IO != "batch" || r.Generator.CaptureDrops != 0 || len(r.Unexpected) != 0 {
			t.Errorf("%q: %+v %v", mode, r.Generator, r.Unexpected)
		}
	}
}

func benchmarkBatchSend(b *testing.B, secure bool) {
	io := batchForTest(b, 1)
	var slot []*stream
	sink := batchStream(b, io, 1)
	for i := range 128 {
		s := batchStream(b, io, uint32(i+2))
		if secure {
			s.protect(testKey(b), suiteSHA1_80)
		}
		s.setDestination(sink.addr())
		slot = append(slot, s)
	}
	snd := io.sender(0)
	b.ReportAllocs()
	for b.Loop() {
		slot = snd.send(slot)
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(slot)), "ns/packet")
}

func BenchmarkBatchSendRTP(b *testing.B)  { benchmarkBatchSend(b, false) }
func BenchmarkBatchSendSRTP(b *testing.B) { benchmarkBatchSend(b, true) }

// A reader too far behind to hand over a closing call's audio must not make that look like loss on the SBC.
func TestBatchReportsAStreamClosedBeforeTheCaptureCaughtUp(t *testing.T) {
	stuck := &linuxBatch{start: time.Now(), captures: []*capture{{}}}
	stuck.release(&stream{local: netip.AddrPortFrom(loop, 9)})
	if n := stuck.behind(); n != 1 {
		t.Errorf("%d", n)
	}
}

// Only "nothing more to read" says that the socket was emptied.
func TestBatchEmptiedMeansEmptied(t *testing.T) {
	for _, c := range []struct {
		n     int
		errno syscall.Errno
		want  bool
	}{{0, syscall.EAGAIN, true}, {3, 0, true}, {recvBatch, 0, false}, {0, syscall.EINTR, false}, {0, syscall.ENOMEM, false}, {0, syscall.ENETDOWN, false}} {
		if got := emptied(c.n, c.errno); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

// A transmit path that stalls must not hold the calls' locks, and with them the end of the run, for ever.
func TestBatchSendsDoNotBlockForEver(t *testing.T) {
	b := batchForTest(t, 1)
	var tv syscall.Timeval
	size := uint32(unsafe.Sizeof(tv))
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(b.(*linuxBatch).senders[0].fd), syscall.SOL_SOCKET, syscall.SO_SNDTIMEO,
		uintptr(unsafe.Pointer(&tv)), uintptr(unsafe.Pointer(&size)), 0) //nolint:gosec // the kernel writes the value
	if errno != 0 || tv.Sec == 0 && tv.Usec == 0 {
		t.Errorf("send timeout %+v %v", tv, errno)
	}
}
