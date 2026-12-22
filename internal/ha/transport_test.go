// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func udp(t *testing.T) (*net.UDPConn, netip.AddrPort) {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("no loopback UDP: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, c.LocalAddr().(*net.UDPAddr).AddrPort()
}

type node struct {
	tr      *Tracker
	run     *Runner
	cancel  context.CancelFunc
	done    chan error
	mu      sync.Mutex
	refused []error
}

// pairOnLoopback wires two runners over two loopback "paths" each.
func pairOnLoopback(t *testing.T, stA, stB State) (*node, *node) {
	t.Helper()
	trA, _ := NewTracker(1, key, 100, 500*time.Millisecond)
	trB, _ := NewTracker(2, key, 200, 500*time.Millisecond)
	a1, a1p := udp(t)
	a2, a2p := udp(t)
	b1, b1p := udp(t)
	b2, b2p := udp(t)
	mk := func(tr *Tracker, st State, c1, c2 *net.UDPConn, p1, p2 netip.AddrPort) *node {
		n := &node{tr: tr, done: make(chan error, 1)}
		n.run = &Runner{Tracker: tr, State: func() State { return st }, Interval: 50 * time.Millisecond,
			Endpoints: []Endpoint{{Path: PathLink, Conn: c1, Peer: p1}, {Path: PathSecond, Conn: c2, Peer: p2}},
			OnRefused: func(_ Path, err error) { n.mu.Lock(); n.refused = append(n.refused, err); n.mu.Unlock() }}
		return n
	}
	na := mk(trA, stA, a1, a2, b1p, b2p)
	nb := mk(trB, stB, b1, b2, a1p, a2p)
	for _, n := range []*node{na, nb} {
		ctx, cancel := context.WithCancel(context.Background())
		n.cancel = cancel
		go func(n *node) { n.done <- n.run.Run(ctx) }(n)
		t.Cleanup(func() { cancel(); waitDone(n.done) })
	}
	return na, nb
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 1000; i++ {
		if f() {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("never: %s", what)
}

func TestTwoNodesHearEachOtherOnBothPathsOverUDP(t *testing.T) {
	a, b := pairOnLoopback(t, state(Active, 5), state(Standby, 0))
	eventually(t, "b hears a on both paths", func() bool {
		p := b.tr.Peer(time.Now())
		return p.OnLink && p.OnSecond && p.Role == Active && p.Term == 5
	})
	eventually(t, "a hears b on both paths", func() bool {
		p := a.tr.Peer(time.Now())
		return p.OnLink && p.OnSecond && p.Role == Standby
	})
}

func TestAStoppedNodeIsLostOnBothPaths(t *testing.T) {
	a, b := pairOnLoopback(t, state(Active, 5), state(Standby, 0))
	eventually(t, "heard", func() bool { p := b.tr.Peer(time.Now()); return p.OnLink && p.OnSecond })
	a.cancel()
	waitDone(a.done)
	a.done <- nil // the cleanup waits for it again
	eventually(t, "lost", func() bool { p := b.tr.Peer(time.Now()); return !p.OnLink && !p.OnSecond })
}

func TestAPacketFromAnotherSourceIsIgnoredEvenWhenItIsAuthentic(t *testing.T) {
	trA, _ := NewTracker(1, key, 100, time.Second)
	trB, _ := NewTracker(2, key, 200, time.Second)
	cB, pB := udp(t)
	_, pA := udp(t) // the address b expects its peer at: nothing listens there
	n := &node{tr: trB, done: make(chan error, 1)}
	n.run = &Runner{Tracker: trB, State: func() State { return state(Standby, 0) }, Interval: 50 * time.Millisecond,
		Endpoints: []Endpoint{{Path: PathLink, Conn: cB, Peer: pA}}, OnRefused: func(_ Path, err error) {
			if errors.Is(err, errSource) {
				n.mu.Lock()
				n.refused = append(n.refused, err)
				n.mu.Unlock()
			}
		}}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { n.done <- n.run.Run(ctx) }()
	t.Cleanup(func() { cancel(); waitDone(n.done) })
	// an authentic heartbeat from a socket that is not the peer's
	evil, _ := udp(t)
	for i := 0; i < 5; i++ {
		_, err := evil.WriteToUDPAddrPort(trA.Build(state(Active, 9), time.Now()), pB)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if p := trB.Peer(time.Now()); p.OnLink || p.Role != Unknown {
		t.Errorf("a packet from an address that is not the peer's was taken: %+v", p)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.refused) == 0 {
		t.Error("the packets from another source were not reported")
	}
}

func TestOversizedAndGarbagePacketsAreRefusedAndCounted(t *testing.T) {
	a, b := pairOnLoopback(t, state(Active, 5), state(Standby, 0))
	_ = a
	// find b's link socket address through the runner
	dst := b.run.Endpoints[0].Conn.LocalAddr().(*net.UDPAddr).AddrPort()
	src := a.run.Endpoints[0].Conn // the peer's own socket: the source address matches
	valid := a.tr.Build(state(Active, 5), time.Now())
	for _, pkt := range [][]byte{make([]byte, 10), make([]byte, MessageSize+500), nil, append(valid, 0)} { // the last is a good heartbeat with a byte more
		_, _ = src.WriteToUDPAddrPort(pkt, dst)
	}
	eventually(t, "refusals are reported", func() bool { b.mu.Lock(); defer b.mu.Unlock(); return len(b.refused) >= 4 })
	// the pair still works
	eventually(t, "still heard", func() bool { return b.tr.Peer(time.Now()).OnLink })
}

func TestARunnerNeedsItsPartsAndSaneTimes(t *testing.T) {
	trA, _ := NewTracker(1, key, 1, time.Second)
	c, p := udp(t)
	good := Runner{Tracker: trA, State: func() State { return State{} }, Interval: 100 * time.Millisecond, Endpoints: []Endpoint{{Path: PathLink, Conn: c, Peer: p}}}
	for name, mut := range map[string]func(*Runner){
		"no tracker": func(r *Runner) { r.Tracker = nil },
		"interval over a fifth of the dead time less the margin": func(r *Runner) { r.Interval = 200 * time.Millisecond },
		"an interval under the shortest":                         func(r *Runner) { r.Interval = 20 * time.Millisecond },
		"two paths on one socket": func(r *Runner) {
			r.Endpoints = append(r.Endpoints, Endpoint{Path: PathSecond, Conn: r.Endpoints[0].Conn, Peer: r.Endpoints[0].Peer})
		},
		"an IPv4-mapped peer": func(r *Runner) { r.Endpoints[0].Peer = netip.AddrPortFrom(netip.MustParseAddr("::ffff:127.0.0.1"), 9) },
		"no state":            func(r *Runner) { r.State = nil },
		"no endpoints":        func(r *Runner) { r.Endpoints = nil },
		"a connected socket": func(r *Runner) {
			c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9})
			if err != nil {
				t.Skip(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			r.Endpoints[0].Conn = c
		},
		"interval zero":  func(r *Runner) { r.Interval = 0 },
		"no connection":  func(r *Runner) { r.Endpoints = []Endpoint{{Path: PathLink, Peer: p}} },
		"two on a path":  func(r *Runner) { r.Endpoints = append(r.Endpoints, r.Endpoints[0]) },
		"a bad path":     func(r *Runner) { r.Endpoints[0].Path = 9 },
		"unset peer":     func(r *Runner) { r.Endpoints[0].Peer = netip.AddrPort{} },
		"peer port zero": func(r *Runner) { r.Endpoints[0].Peer = netip.AddrPortFrom(p.Addr(), 0) },
	} {
		r := Runner{Tracker: good.Tracker, State: good.State, Interval: good.Interval, Endpoints: append([]Endpoint(nil), good.Endpoints...)}
		mut(&r)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := r.Run(ctx); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// waitDone waits for a runner to return; what it returns is nil when its context is cancelled.
func waitDone(c chan error) {
	if err := <-c; err != nil {
		panic(err)
	}
}

// A socket that an earlier run was stopped on is used again: the deadline that woke the reader is gone, and the reader does not spin.
func TestARunnerCanBeStartedAgainOnTheSameSockets(t *testing.T) {
	a, b := pairOnLoopback(t, state(Active, 5), state(Standby, 0))
	eventually(t, "heard", func() bool { p := a.tr.Peer(time.Now()); return p.OnLink && p.OnSecond })
	a.cancel()
	waitDone(a.done)
	a.done <- nil
	eventually(t, "lost", func() bool { p := a.tr.Peer(time.Now()); return !p.OnLink && !p.OnSecond })
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	a.done = make(chan error, 1)
	go func() { a.done <- a.run.Run(ctx) }()
	eventually(t, "heard again", func() bool { p := a.tr.Peer(time.Now()); return p.OnLink && p.OnSecond })
	cancel()
	waitDone(a.done)
	a.done <- nil // the cleanup of the pair waits for it
	_ = b
}

// The first heartbeat goes out at once, not after an interval; a send that fails is reported.
func TestTheFirstHeartbeatGoesOutAtOnceAndASendFailureIsReported(t *testing.T) {
	trA, _ := NewTracker(1, key, 1, 10*time.Second)
	cA, _ := udp(t)
	cB, pB := udp(t)
	_ = cB
	r := &Runner{Tracker: trA, State: func() State { return state(Standby, 0) }, Interval: time.Second, Endpoints: []Endpoint{{Path: PathLink, Conn: cA, Peer: pB}}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	_ = cB.SetReadDeadline(time.Now().Add(500 * time.Millisecond)) // far less than the interval
	buf := make([]byte, 200)
	if n, _, err := cB.ReadFromUDPAddrPort(buf); err != nil || n != MessageSize {
		t.Errorf("no heartbeat at once: %d %v", n, err)
	}
	cancel()
	waitDone(done)

	// a socket that is closed cannot send: the failure is told
	cC, pC := udp(t)
	var mu sync.Mutex
	var sendErrs int
	r2 := &Runner{Tracker: trA, State: func() State { return state(Standby, 0) }, Interval: 100 * time.Millisecond, Endpoints: []Endpoint{{Path: PathLink, Conn: cC, Peer: pB}},
		OnSendError: func(Path, error) { mu.Lock(); sendErrs++; mu.Unlock() }}
	_ = pC
	_ = cC.Close()
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- r2.Run(ctx2) }()
	eventually(t, "the send failure is reported", func() bool { mu.Lock(); defer mu.Unlock(); return sendErrs > 0 })
	cancel2()
	waitDone(done2)
}

// A second Run while the first is going is refused (its stop would leave the second reader deaf).
func TestARunnerRefusesASecondRunWhileRunning(t *testing.T) {
	a, _ := pairOnLoopback(t, state(Active, 5), state(Standby, 0))
	eventually(t, "running", func() bool { return a.tr.Peer(time.Now()).OnLink })
	if err := a.run.Run(context.Background()); err == nil {
		t.Error("a second run was started")
	}
}
