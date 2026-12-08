// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// G.711 µ-law, 20 ms: 160 samples of one byte after the 12 byte RTP header.
const (
	ptime       = 20 * time.Millisecond
	payloadSize = 160
	packetSize  = 12 + payloadSize
	silence     = 0xff
	// slots spreads the streams of a sender over the 20 ms of a packet interval, so that they do not leave in one burst.
	slots    = 20
	slotTime = ptime / slots
	// a packet sent this long after its time is counted late; one that would be later than skipAfter is not sent at all
	lateAfter = 10 * time.Millisecond
	skipAfter = 100 * time.Millisecond
)

type streamStats struct {
	sent, received, foreign, duplicates, sendErrors uint64
}

// stream is one side's audio of one call: it sends from the address it advertised and counts what arrives there.
type stream struct {
	conn  *net.UDPConn
	local netip.AddrPort
	ssrc  uint32
	from  []netip.Addr

	mu        sync.Mutex // guards the sending half
	dst       netip.AddrPort
	stopped   bool
	pkt       [packetSize]byte
	seq       uint16
	ts        uint32
	sent      uint64
	sendFails uint64

	expect atomic.Uint32 // the SSRC the far side sends with, 0 for any

	// owned by the reader until done is closed
	received, foreign, duplicates uint64
	highest                       uint16
	window                        uint64
	done                          chan struct{}

	once  sync.Once
	final streamStats
}

// openStream opens the socket of a stream. With from, only audio from those addresses counts.
func openStream(ip netip.Addr, ssrc uint32, from ...netip.Addr) (*stream, error) {
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	if err != nil {
		return nil, err
	}
	s := &stream{conn: c, ssrc: ssrc, from: from, done: make(chan struct{})}
	s.local = netip.AddrPortFrom(ip, uint16(c.LocalAddr().(*net.UDPAddr).Port)) //nolint:gosec // a port fits
	s.pkt[0] = 0x80
	binary.BigEndian.PutUint32(s.pkt[8:], ssrc)
	for i := 12; i < packetSize; i++ {
		s.pkt[i] = silence
	}
	go s.receive()
	return s, nil
}

func (s *stream) addr() netip.AddrPort { return s.local }

func (s *stream) expectSSRC(v uint32) { s.expect.Store(v) }

func (s *stream) setDestination(ap netip.AddrPort) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dst = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// send writes the next packet. It reports false once the stream is stopped.
func (s *stream) send() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return false
	}
	binary.BigEndian.PutUint16(s.pkt[2:], s.seq)
	binary.BigEndian.PutUint32(s.pkt[4:], s.ts)
	s.seq++
	s.ts += payloadSize
	if _, err := s.conn.WriteToUDPAddrPort(s.pkt[:], s.dst); err != nil {
		s.sendFails++
	} else {
		s.sent++
	}
	return true
}

// stop ends the sending; the stream keeps receiving until it is closed.
func (s *stream) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true
}

func (s *stream) receive() {
	defer close(s.done)
	var buf [2048]byte
	for {
		n, from, err := s.conn.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			return
		}
		want := s.expect.Load()
		if (len(s.from) > 0 && !slices.Contains(s.from, from.Addr().Unmap())) || n < 12 || buf[0]&0xc0 != 0x80 || (want != 0 && binary.BigEndian.Uint32(buf[8:]) != want) {
			s.foreign++
			continue
		}
		s.count(binary.BigEndian.Uint16(buf[2:]))
	}
}

// count notes a sequence number; a repeat within the last 64 is a duplicate, so that it cannot hide a loss.
func (s *stream) count(seq uint16) {
	ahead := int16(seq - s.highest) //nolint:gosec // wrapping difference
	switch {
	case s.received == 0:
		s.highest, s.window = seq, 1
	case ahead > 0:
		s.window = s.window<<uint(ahead) | 1
		s.highest = seq
	case -int(ahead) < 64:
		bit := uint64(1) << uint(-int(ahead))
		if s.window&bit != 0 {
			s.duplicates++
			return
		}
		s.window |= bit
	}
	s.received++
}

// close reads what is already queued, then releases the socket. Calling it again returns the same numbers.
func (s *stream) close() streamStats {
	s.once.Do(func() {
		s.stop()
		_ = s.conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		<-s.done
		_ = s.conn.Close()
		s.final = streamStats{sent: s.sent, received: s.received, foreign: s.foreign, duplicates: s.duplicates, sendErrors: s.sendFails}
	})
	return s.final
}

// pacerHealth says whether the senders kept their schedule.
type pacerHealth struct {
	late, skipped atomic.Uint64
	maxLag        atomic.Int64
}

// due accounts for n packets that are lag behind their time, and says whether to send them.
func (h *pacerHealth) due(lag time.Duration, n int) bool {
	for {
		old := h.maxLag.Load()
		if int64(lag) <= old || h.maxLag.CompareAndSwap(old, int64(lag)) {
			break
		}
	}
	switch {
	case lag > skipAfter:
		h.skipped.Add(uint64(n)) //nolint:gosec // a count
		return false
	case lag > lateAfter:
		h.late.Add(uint64(n)) //nolint:gosec // a count
	}
	return true
}

type shard struct {
	mu      sync.Mutex
	pending []*stream
}

// pacer sends the packets of all streams from a few goroutines.
type pacer struct {
	pacerHealth
	shards []*shard
	next   atomic.Uint64
	quit   chan struct{}
	wg     sync.WaitGroup
}

func newPacer(n int) *pacer {
	p := &pacer{quit: make(chan struct{})}
	for range max(n, 1) {
		sh := &shard{}
		p.shards = append(p.shards, sh)
		p.wg.Add(1)
		go p.run(sh)
	}
	return p
}

// start sends a packet of s to dst every 20 ms until s is stopped.
func (p *pacer) start(s *stream, dst netip.AddrPort) {
	s.setDestination(dst)
	sh := p.shards[p.next.Add(1)%uint64(len(p.shards))]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.pending = append(sh.pending, s)
}

func (p *pacer) run(sh *shard) {
	defer p.wg.Done()
	var wheel [slots][]*stream
	fill := 0
	timer := time.NewTimer(0)
	defer timer.Stop()
	begin := time.Now()
	for tick := 0; ; tick++ {
		due := begin.Add(time.Duration(tick) * slotTime)
		if wait := time.Until(due); wait > 0 {
			timer.Reset(wait)
			select {
			case <-p.quit:
				return
			case <-timer.C:
			}
		} else {
			select {
			case <-p.quit:
				return
			default:
			}
		}
		sh.mu.Lock()
		for _, s := range sh.pending {
			wheel[fill%slots] = append(wheel[fill%slots], s)
			fill++
		}
		clear(sh.pending)
		sh.pending = sh.pending[:0]
		sh.mu.Unlock()

		slot := &wheel[tick%slots]
		if len(*slot) == 0 || !p.due(time.Since(due), len(*slot)) {
			continue
		}
		keep := (*slot)[:0]
		for _, s := range *slot {
			if s.send() {
				keep = append(keep, s)
			}
		}
		clear((*slot)[len(keep):])
		*slot = keep
	}
}

func (p *pacer) close() {
	close(p.quit)
	p.wg.Wait()
}
