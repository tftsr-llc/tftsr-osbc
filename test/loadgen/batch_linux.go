// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux && (amd64 || arm64)

package main

// Batched audio. Sending: one raw socket per sending goroutine, with our own IP and UDP headers, and sendmmsg, so that
// one system call carries the packets of many calls (the kernel still routes them). Receiving: packet sockets that see
// every UDP datagram to the generator's address, shared out by flow between a few readers with recvmmsg; the call's own
// socket stays bound (no ICMP errors go back) with a filter that queues nothing on it. Both need CAP_NET_RAW.

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	sendBatch = 128
	recvBatch = 256
	// how long a reader lets datagrams gather once it has caught up
	pollEvery     = 2 * time.Millisecond
	captureBuffer = 32 << 20
	sendBuffer    = 8 << 20
	// how long a send may block (the streams of the batch are locked meanwhile) before its packet counts as failed
	sendTimeout = 100 * time.Millisecond
	maxCaptured = 2048

	ethernetIPv4     = 0x0800
	solPacket        = 263
	packetStatistics = 6
	packetAuxdata    = 8
	packetFanout     = 18
	fanoutByFlow     = 0
	fanoutUniqueID   = 0x2000
	// of tpacket_auxdata.tp_status: the checksum is still to be filled in, or was already checked
	checksumNotReady = 1 << 3
	checksumValid    = 1 << 7
)

type mmsghdr struct {
	hdr syscall.Msghdr
	n   uint32
	_   [4]byte
}

type linuxBatch struct {
	table    [65536]atomic.Pointer[stream] // by local port
	start    time.Time
	captures []*capture
	senders  []*rawSender
	quit     chan struct{}
	wg       sync.WaitGroup
	lost     atomic.Uint64
	late     atomic.Uint64 // streams released before every reader had caught up
	once     sync.Once
}

type capture struct {
	fd      int
	drained atomic.Int64 // when (since start) the latest pass that emptied the socket began

	msgs [recvBatch]mmsghdr
	iovs [recvBatch]syscall.Iovec
	data [recvBatch][maxCaptured]byte
	aux  [recvBatch][64]byte
}

type rawSender struct {
	fd    int
	msgs  [sendBatch]mmsghdr
	iovs  [sendBatch]syscall.Iovec
	to    [sendBatch]syscall.RawSockaddrInet4
	data  [sendBatch][ipUDPHeader + packetSize + maxTag]byte
	held  [sendBatch]*stream // locked, from the writing of their packet until it is counted
	count int
}

func htons(v uint16) uint16 { return v<<8 | v>>8 } // both architectures are little endian

func attach(fd int, program []syscall.SockFilter) error {
	f := syscall.SockFprog{Len: uint16(len(program)), Filter: &program[0]} //nolint:gosec // a few instructions
	_, _, errno := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER,
		uintptr(unsafe.Pointer(&f)), unsafe.Sizeof(f), 0) //nolint:gosec // the kernel reads the program
	if errno != 0 {
		return errno
	}
	return nil
}

// setBuffer asks for the size past the system's limit, which needs CAP_NET_ADMIN, and otherwise for as much of it as
// net.core.rmem_max or wmem_max allow.
func setBuffer(fd, force, plain, size int) {
	if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, force, size) != nil {
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, plain, size)
	}
}

// toAddress keeps only unfragmented UDP to ip. The packet socket is of the cooked kind: offset 0 is the IP header.
func toAddress(ip netip.Addr) []syscall.SockFilter {
	a := ip.As4()
	return []syscall.SockFilter{
		{Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: 9},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: protocolUDP, Jf: 5},
		{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_ABS, K: 6},
		{Code: syscall.BPF_JMP | syscall.BPF_JSET | syscall.BPF_K, K: 0x3fff, Jt: 3},
		{Code: syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS, K: 16},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: binary.BigEndian.Uint32(a[:]), Jf: 1},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: maxCaptured},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: 0},
	}
}

func openCapture(local netip.Addr) (*capture, error) {
	// no protocol yet: nothing arrives before the filter is there
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("packet socket (needs CAP_NET_RAW): %w", err)
	}
	c := &capture{fd: fd}
	err = attach(fd, toAddress(local))
	if err == nil {
		setBuffer(fd, syscall.SO_RCVBUFFORCE, syscall.SO_RCVBUF, captureBuffer)
		err = syscall.SetsockoptInt(fd, solPacket, packetAuxdata, 1)
	}
	if err == nil {
		err = syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(ethernetIPv4)})
	}
	if err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	for i := range c.msgs {
		c.iovs[i].Base = &c.data[i][0]
		c.iovs[i].SetLen(maxCaptured)
		c.msgs[i].hdr.Iov, c.msgs[i].hdr.Iovlen = &c.iovs[i], 1
		c.msgs[i].hdr.Control = &c.aux[i][0]
	}
	return c, nil
}

func openRawSender(local netip.Addr) (*rawSender, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_RAW)
	if err != nil {
		return nil, fmt.Errorf("raw socket (needs CAP_NET_RAW): %w", err)
	}
	// bound, so that routes chosen by source address are the ones the call's own socket would take
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: local.As4()}); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("raw socket: %w", err)
	}
	setBuffer(fd, syscall.SO_SNDBUFFORCE, syscall.SO_SNDBUF, sendBuffer)
	limit := syscall.NsecToTimeval(int64(sendTimeout))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &limit); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("raw socket: %w", err)
	}
	r := &rawSender{fd: fd}
	for i := range r.msgs {
		r.iovs[i].Base = &r.data[i][0]
		r.to[i].Family = syscall.AF_INET
		h := &r.msgs[i].hdr
		h.Iov, h.Iovlen = &r.iovs[i], 1
		h.Name, h.Namelen = (*byte)(unsafe.Pointer(&r.to[i])), syscall.SizeofSockaddrInet4 //nolint:gosec // a socket address
	}
	return r, nil
}

// joinFanout shares the datagrams between the captures, a flow always to the same one. The kernel picks the group's
// number, so that two generators on a host cannot end up in one group.
func joinFanout(captures []*capture) error {
	if len(captures) < 2 {
		return nil
	}
	if err := syscall.SetsockoptInt(captures[0].fd, solPacket, packetFanout, (fanoutByFlow|fanoutUniqueID)<<16); err != nil {
		return err
	}
	group, err := syscall.GetsockoptInt(captures[0].fd, solPacket, packetFanout)
	if err != nil {
		return err
	}
	for _, c := range captures[1:] {
		if err := syscall.SetsockoptInt(c.fd, solPacket, packetFanout, group&0xffff|fanoutByFlow<<16); err != nil {
			return err
		}
	}
	return nil
}

func openBatch(local netip.Addr, workers int) (batcher, error) {
	if !local.Is4() {
		return nil, fmt.Errorf("batched audio is IPv4 only")
	}
	b := &linuxBatch{start: time.Now(), quit: make(chan struct{})}
	for range max(workers, 1) {
		s, err := openRawSender(local)
		if err != nil {
			b.close()
			return nil, err
		}
		b.senders = append(b.senders, s)
		c, err := openCapture(local)
		if err != nil {
			b.close()
			return nil, err
		}
		b.captures = append(b.captures, c)
	}
	if err := joinFanout(b.captures); err != nil {
		b.close()
		return nil, fmt.Errorf("packet fanout: %w", err)
	}
	for _, c := range b.captures {
		b.wg.Add(1)
		go b.read(c)
	}
	return b, nil
}

func (b *linuxBatch) adopt(s *stream) error {
	raw, err := s.conn.SyscallConn()
	if err != nil {
		return err
	}
	var filtered error
	if err := raw.Control(func(fd uintptr) {
		filtered = attach(int(fd), []syscall.SockFilter{{Code: syscall.BPF_RET | syscall.BPF_K, K: 0}})
	}); err != nil {
		return err
	}
	if filtered != nil {
		return filtered
	}
	b.table[s.local.Port()].Store(s)
	return nil
}

// release waits a moment for what is on its way, then until every reader has emptied its socket since, so that all
// that had arrived by then is counted.
func (b *linuxBatch) release(s *stream) {
	time.Sleep(20 * time.Millisecond)
	since := int64(time.Since(b.start))
	give := time.Now().Add(time.Second)
	behind := false
	for _, c := range b.captures {
		for c.drained.Load() <= since && time.Now().Before(give) {
			time.Sleep(pollEvery)
		}
		behind = behind || c.drained.Load() <= since
	}
	if behind { // what is still queued for the stream will show as lost, and that is this host's doing
		b.late.Add(1)
	}
	b.table[s.local.Port()].CompareAndSwap(s, nil)
}

func (b *linuxBatch) behind() uint64 { return b.late.Load() }

// emptied says whether a reading of up to recvBatch datagrams left nothing waiting.
func emptied(n int, errno syscall.Errno) bool {
	return errno == syscall.EAGAIN || errno == 0 && n < recvBatch
}

func (b *linuxBatch) read(c *capture) {
	defer b.wg.Done()
	for {
		select {
		case <-b.quit:
			return
		default:
		}
		began := int64(time.Since(b.start))
		for i := range c.msgs {
			c.msgs[i].hdr.SetControllen(len(c.aux[i]))
		}
		r, _, errno := syscall.Syscall6(sysRecvmmsg, uintptr(c.fd), uintptr(unsafe.Pointer(&c.msgs[0])), recvBatch, syscall.MSG_DONTWAIT, 0, 0) //nolint:gosec // the kernel fills the batch
		n := int(r)                                                                                                                             //nolint:gosec // at most the batch
		if errno != 0 {
			n = 0
		}
		for i := range n {
			b.deliver(c.data[i][:c.msgs[i].n], auxStatus(c.aux[i][:c.msgs[i].hdr.Controllen]))
		}
		switch {
		case emptied(n, errno):
			c.drained.Store(began)
			time.Sleep(pollEvery)
		case errno != 0: // for one an interface that went down: not a reason to spin, nor to call the socket empty
			time.Sleep(pollEvery)
		}
	}
}

// auxStatus is tp_status of the PACKET_AUXDATA control message, 0 without one.
func auxStatus(control []byte) uint32 {
	const header = syscall.SizeofCmsghdr
	if len(control) < header+4 || binary.LittleEndian.Uint32(control[8:]) != solPacket || binary.LittleEndian.Uint32(control[12:]) != packetAuxdata {
		return 0
	}
	return binary.LittleEndian.Uint32(control[header:])
}

func (b *linuxBatch) deliver(datagram []byte, status uint32) {
	src, port, payload, ok := readUDP4(datagram, status&(checksumNotReady|checksumValid) == 0)
	if !ok {
		return
	}
	if s := b.table[port].Load(); s != nil {
		s.arrived(src.Addr(), payload)
	}
}

func (b *linuxBatch) sender(i int) slotSender { return b.senders[i] } // one each: two goroutines must never share one

// drops adds up PACKET_STATISTICS, which the kernel zeroes on every reading.
func (b *linuxBatch) drops() uint64 {
	for _, c := range b.captures {
		var stats struct{ packets, drops uint32 }
		size := uint32(unsafe.Sizeof(stats))
		_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(c.fd), solPacket, packetStatistics,
			uintptr(unsafe.Pointer(&stats)), uintptr(unsafe.Pointer(&size)), 0) //nolint:gosec // the kernel writes the counters
		if errno == 0 {
			b.lost.Add(uint64(stats.drops))
		}
	}
	return b.lost.Load()
}

// close ends the readers. The sending goroutines must have ended already.
func (b *linuxBatch) close() {
	b.once.Do(func() {
		close(b.quit)
		b.wg.Wait()
		for _, c := range b.captures {
			_ = syscall.Close(c.fd)
		}
		for _, s := range b.senders {
			_ = syscall.Close(s.fd)
		}
	})
}

// send holds the lock of each stream until its packet is counted, so that stop and close see exact numbers. Only the
// goroutine whose slot a stream is in ever holds more than one, and a stream is in one slot once.
func (r *rawSender) send(slot []*stream) []*stream {
	keep := slot[:0]
	for _, s := range slot {
		s.mu.Lock()
		if s.stopped {
			s.mu.Unlock()
			continue
		}
		keep = append(keep, s)
		if !s.dst.Addr().Is4() {
			s.fail("destination is not IPv4")
			s.mu.Unlock()
			continue
		}
		i := r.count
		n := s.next(r.data[i][ipUDPHeader:])
		r.iovs[i].SetLen(writeUDP4(r.data[i][:], s.local, s.dst, n))
		r.to[i].Addr = s.dst.Addr().As4()
		r.held[i] = s
		if r.count++; r.count == sendBatch {
			r.flush()
		}
	}
	r.flush()
	return keep
}

func (r *rawSender) flush() {
	sendQueued(r, r.count)
	clear(r.held[:r.count])
	r.count = 0
}

func (r *rawSender) submit(from int) (int, syscall.Errno) {
	n, _, errno := syscall.Syscall6(sysSendmmsg, uintptr(r.fd), uintptr(unsafe.Pointer(&r.msgs[from])), uintptr(r.count-from), 0, 0, 0) //nolint:gosec // the kernel reads the batch
	if errno != 0 {
		return 0, errno
	}
	return int(n), 0 //nolint:gosec // at most the batch
}

func (r *rawSender) sent(i int) {
	r.held[i].sent++
	r.held[i].mu.Unlock()
}

func (r *rawSender) retrying(i int, errno syscall.Errno) { r.held[i].retrying(errno) }

func (r *rawSender) failed(i int, errno syscall.Errno) {
	r.held[i].fail(causeOf(errno))
	r.held[i].mu.Unlock()
}
