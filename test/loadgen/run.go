// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// packetConn is a SIP socket.
type packetConn interface {
	ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort([]byte, netip.AddrPort) (int, error)
	Close() error
}

// Config is one run.
type Config struct {
	SBC                   netip.AddrPort
	AlsoFrom              []netip.Addr // other addresses of the SBC that may send to the generator
	LocalIP               netip.Addr
	CallerPort, TrunkPort int
	Number                string
	CPS                   float64
	Concurrent, Calls     int
	Senders               int
	Hold, Jitter          time.Duration
	Duration              time.Duration
	T1                    time.Duration
	Drain                 time.Duration
	SetupTimeout          time.Duration
	Media                 bool

	// for the tests
	reject    int
	ring      time.Duration
	trunkMute bool
	wrap      func(role string, c packetConn) packetConn
}

const (
	timerT2       = 4 * time.Second
	sipRcvBuffer  = 8 << 20
	maxStartLagOK = 100 * time.Millisecond
	maxDatagram   = 65535
)

func (c *Config) defaults() {
	if c.T1 <= 0 {
		c.T1 = 500 * time.Millisecond
	}
	if c.SetupTimeout <= 0 {
		c.SetupTimeout = time.Minute
	}
}

// timeout is how long a transaction is tried (timers B and F), and how long a finished one is remembered.
func (c *Config) timeout() time.Duration { return 64 * c.T1 }

type generator struct {
	cfg     Config
	stats   stats
	pacer   *pacer
	allowed []netip.Addr

	caller, trunk       packetConn
	callerAt, trunkAt   netip.AddrPort
	runID               string
	serial              atomic.Uint64
	ssrcBase            uint32
	readers, trunkCalls sync.WaitGroup
	quit                chan struct{}
	closeOnce           sync.Once
	mu                  sync.Mutex
	outgoing            map[string]*uacCall
	incoming            map[string]*uasCall
	pairs               map[string]*stream // the caller's stream of a call, for the trunk to find
	answeringStreams    map[string]*stream // and the trunk's, for the caller
	trunkUp             int                // calls the trunk is serving
	shuttingDown        bool
}

func newGenerator(cfg Config) (*generator, error) {
	cfg.defaults()
	var seed [8]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	g := &generator{cfg: cfg, runID: hex.EncodeToString(seed[:4]), ssrcBase: binary.BigEndian.Uint32(seed[4:]),
		quit: make(chan struct{}), outgoing: map[string]*uacCall{}, incoming: map[string]*uasCall{},
		pairs: map[string]*stream{}, answeringStreams: map[string]*stream{}}
	// without an SBC (the tests) the far side is this host itself
	first := cfg.LocalIP
	if cfg.SBC.IsValid() {
		first = cfg.SBC.Addr()
	}
	g.allowed = append([]netip.Addr{first}, cfg.AlsoFrom...)
	var err error
	if g.caller, g.callerAt, err = g.listen("caller", cfg.CallerPort); err != nil {
		return nil, err
	}
	if g.trunk, g.trunkAt, err = g.listen("trunk", cfg.TrunkPort); err != nil {
		_ = g.caller.Close()
		return nil, err
	}
	g.pacer = newPacer(cfg.Senders)
	g.readers.Add(2)
	go g.read(g.caller, g.callerReceives)
	go g.read(g.trunk, g.trunkReceives)
	return g, nil
}

func (g *generator) listen(role string, port int) (packetConn, netip.AddrPort, error) {
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(g.cfg.LocalIP, uint16(port)))) //nolint:gosec // validated port
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	// the kernel caps these at net.core.rmem_max; too small a buffer shows as retransmissions and in the report's drop counter
	_ = c.SetReadBuffer(sipRcvBuffer)
	_ = c.SetWriteBuffer(sipRcvBuffer)
	at := netip.AddrPortFrom(g.cfg.LocalIP, uint16(c.LocalAddr().(*net.UDPAddr).Port)) //nolint:gosec // a port fits
	if g.cfg.wrap != nil {
		return g.cfg.wrap(role, c), at, nil
	}
	return c, at, nil
}

func (g *generator) callerAddr() netip.AddrPort { return g.callerAt }
func (g *generator) trunkAddr() netip.AddrPort  { return g.trunkAt }

// read hands every SIP message from the SBC to handle. Everything else is counted and dropped, so that no one else
// can make the generator answer, or send audio anywhere.
func (g *generator) read(c packetConn, handle func(*message, netip.AddrPort)) {
	defer g.readers.Done()
	buf := make([]byte, maxDatagram)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case <-g.quit:
				return
			default:
				// an ICMP error of an earlier datagram can surface here: the socket is still good
				g.stats.unexpected("socket read error")
				time.Sleep(time.Millisecond)
				continue
			}
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if !slices.Contains(g.allowed, from.Addr()) {
			g.stats.unexpected("datagram not from the SBC")
			continue
		}
		if n <= 4 { // keep-alive
			if string(buf[:n]) == "\r\n\r\n" || string(buf[:n]) == "\r\n" {
				continue
			}
		}
		m, err := parseMessage(buf[:n])
		if err != nil {
			g.stats.unexpected("unreadable datagram")
			continue
		}
		handle(m, from)
	}
}

func (g *generator) send(c packetConn, b []byte, to netip.AddrPort) {
	if _, err := c.WriteToUDPAddrPort(b, to); err != nil {
		g.stats.unexpected("SIP send error")
	}
}

func (g *generator) branch() string {
	return "z9hG4bK" + g.runID + "." + strconv.FormatUint(g.serial.Add(1), 36)
}

func (g *generator) tag() string { return g.runID + "-" + strconv.FormatUint(g.serial.Add(1), 36) }

func (g *generator) ssrc() uint32 {
	v := g.ssrcBase + uint32(g.serial.Add(1)) //nolint:gosec // wrapping is fine
	if v == 0 {
		v = 1
	}
	return v
}

func hostUDPDrops() (int64, bool) {
	b, err := os.ReadFile("/proc/net/snmp")
	if err != nil {
		return 0, false
	}
	return udpRcvbufErrors(string(b))
}

// run starts calls at the configured rate until the number or the time is reached, or ctx ends, then waits for them.
// When ctx ends the calls that are up are hung up.
func (g *generator) run(ctx context.Context) *Report {
	begin := time.Now()
	dropsBefore, dropsKnown := hostUDPDrops()
	var calls sync.WaitGroup
	slots := make(chan struct{}, g.cfg.Concurrent)
	interval := time.Duration(math.Round(float64(time.Second) / g.cfg.CPS))
	next := begin
	var worstStart time.Duration
	held := 0
	var deadline <-chan time.Time // nil, never ready, without a run time
	if g.cfg.Duration > 0 {
		deadline = time.After(g.cfg.Duration)
	}
start:
	for i := 0; g.cfg.Calls == 0 || i < g.cfg.Calls; i++ {
		if g.cfg.Duration > 0 && next.Sub(begin) >= g.cfg.Duration {
			break
		}
		select {
		case <-ctx.Done():
			break start
		case <-time.After(time.Until(next)):
		}
		if ctx.Err() != nil {
			break
		}
		select {
		case slots <- struct{}{}:
			worstStart = max(worstStart, time.Since(next))
		default:
			held++
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				break start
			case <-deadline:
				break start
			}
			next = time.Now() // the rate is not made up afterwards
		}
		next = next.Add(interval)
		hold := g.cfg.Hold
		if j := g.cfg.Jitter; j > 0 {
			hold += time.Duration(mrand.Int64N(int64(2*j)+1)) - j //nolint:gosec // spread, not a secret
		}
		calls.Add(1)
		go func() {
			defer calls.Done()
			defer func() { <-slots }()
			g.call(ctx, max(hold, 0))
		}()
	}
	calls.Wait()
	g.endTrunkCalls()

	r := g.stats.report()
	r.Seconds = time.Since(begin).Seconds()
	gen := &r.Generator
	gen.LatePackets, gen.SkippedPackets = g.pacer.late.Load(), g.pacer.skipped.Load()
	gen.MaxSendLagMS = milliseconds(time.Duration(g.pacer.maxLag.Load()))
	gen.MaxCallStartLagMS = milliseconds(worstStart)
	gen.HeldAtCap = held
	gen.FellBehind = gen.SkippedPackets > 0 || gen.LatePackets > r.RTP.Sent/1000 || worstStart > maxStartLagOK
	gen.UDPReceiveBufferErrors = -1
	if after, ok := hostUDPDrops(); ok && dropsKnown {
		gen.UDPReceiveBufferErrors = after - dropsBefore
	}
	return r
}

// talk starts the audio of s toward the address an SDP names, which must be one of the SBC's: no datagram can aim
// the audio at a third party. (An SBC that did not anchor the media shows here too.)
func (g *generator) talk(s *stream, sdp []byte) {
	to, ok := mediaAddress(sdp)
	switch {
	case !ok:
		g.stats.unexpected("SDP without a usable media address")
	case !slices.Contains(g.allowed, to.Addr().Unmap()):
		g.stats.unexpected("media address that is not the SBC's")
	default:
		g.pacer.start(s, to)
	}
}

// endTrunkCalls gives the trunk's side a moment to see the end of its calls, then closes what is left.
func (g *generator) endTrunkCalls() {
	g.refuseNewCalls()
	done := make(chan struct{})
	go func() {
		g.trunkCalls.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(min(g.cfg.timeout(), 5*time.Second)):
	}
	g.stop()
	<-done
}

// refuseNewCalls must come before any wait for the trunk's calls: none may be added while they are waited for.
func (g *generator) refuseNewCalls() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.shuttingDown = true
}

// stop makes every trunk call give up; no new one is taken.
func (g *generator) stop() {
	g.refuseNewCalls()
	g.closeOnce.Do(func() { close(g.quit) })
}

func (g *generator) close() {
	g.stop()
	g.trunkCalls.Wait()
	_ = g.caller.Close()
	_ = g.trunk.Close()
	g.readers.Wait()
	g.pacer.close()
}
