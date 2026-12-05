// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"
)

var testNonce = []byte("0123456789abcdef")

func TestEchoRequestIsAnICMPv4EchoWithAValidChecksum(t *testing.T) {
	b := echoRequest(false, 0x1234, 7, testNonce)
	if len(b) != 8+len(echoPayload)+len(testNonce) || b[0] != 8 || b[1] != 0 || b[4] != 0x12 || b[5] != 0x34 || b[6] != 0 || b[7] != 7 {
		t.Fatalf("% x", b)
	}
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	if uint16(sum) != 0xffff { //nolint:gosec // folded
		t.Errorf("checksum sums to %#x", sum)
	}
}

func TestEchoRequestV6HasTheTypeAndLeavesTheChecksumToTheKernel(t *testing.T) {
	b := echoRequest(true, 1, 2, testNonce)
	if b[0] != 128 || b[1] != 0 || b[2] != 0 || b[3] != 0 {
		t.Errorf("% x", b)
	}
}

func TestEchoReplyMatchesOnlyOurIDAndSequence(t *testing.T) {
	good := func(v6 bool, id, seq uint16) []byte { return replyTo(echoRequest(v6, id, seq, testNonce)) }
	for name, c := range map[string]struct {
		pkt  []byte
		v6   bool
		want bool
	}{
		"v4 reply":             {good(false, 9, 3), false, true},
		"v6 reply":             {good(true, 9, 3), true, true},
		"wrong id":             {good(false, 8, 3), false, false},
		"sequence unsent":      {good(false, 9, 99), false, false},
		"our own request":      {echoRequest(false, 9, 3, testNonce), false, false},
		"another nonce":        {replyTo(echoRequest(false, 9, 3, []byte("fedcba9876543210"))), false, false},
		"no nonce":             {replyTo(echoRequest(false, 9, 3, nil)), false, false},
		"bad checksum":         {func() []byte { b := good(false, 9, 3); b[2] ^= 0xff; return b }(), false, false},
		"an error with ours":   {errorCarrying(echoRequest(false, 9, 3, testNonce), 3), false, false},
		"a v6 error with ours": {errorCarrying(echoRequest(true, 9, 3, testNonce), 1), true, false},
		"v6 request":           {echoRequest(true, 9, 3, testNonce), true, false},
		"short":                {[]byte{0, 0, 0}, false, false},
		"empty":                {nil, false, false},
		"v6 short":             {[]byte{129, 0, 0}, true, false},
		"v6 cut payload":       {good(true, 9, 3)[:20], true, false},
		"v6 long":              {append(good(true, 9, 3), 1), true, false},
		"another payload":      {func() []byte { b := good(true, 9, 3); b[8] ^= 1; return b }(), true, false},
		"v4 type in v6":        {good(false, 9, 3), true, false},
		"code is not 0":        {func() []byte { b := good(false, 9, 3); b[1] = 1; return b }(), false, false},
		"sequence 0":           {good(false, 9, 0), false, false},
	} {
		if got := isEchoReply(c.pkt, c.v6, 9, 3, testNonce); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// replyTo makes the echo reply to a request: the type changes, and the checksum of an IPv4 message is made again.
func replyTo(req []byte) []byte {
	b := append([]byte(nil), req...)
	if b[0] == 128 {
		b[0] = 129
		return b
	}
	b[0] = 0
	b[2], b[3] = 0, 0
	c := icmpChecksum(b)
	b[2], b[3] = byte(c>>8), byte(c) //nolint:gosec // the two bytes of a 16-bit checksum
	return b
}

// errorCarrying is an ICMP error (destination unreachable / time exceeded, or the IPv6 kind) that carries the request it answers.
func errorCarrying(req []byte, typ byte) []byte {
	b := append([]byte{typ, 0, 0, 0, 0, 0, 0, 0}, req...)
	return b
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// a fake network: what is written is answered (or not) by reply
type fakeICMP struct {
	mu     sync.Mutex
	writes [][]byte
	to     []net.Addr
	reply  func(req []byte, to net.Addr) (pkt []byte, from net.Addr)
	queue  chan struct {
		b []byte
		a net.Addr
	}
	closed bool
	dl     time.Time
}

func newFake(reply func(req []byte, to net.Addr) ([]byte, net.Addr)) *fakeICMP {
	return &fakeICMP{reply: reply, queue: make(chan struct {
		b []byte
		a net.Addr
	}, 16)}
}

func (f *fakeICMP) WriteTo(b []byte, a net.Addr) (int, error) {
	f.mu.Lock()
	f.writes = append(f.writes, append([]byte(nil), b...))
	f.to = append(f.to, a)
	f.mu.Unlock()
	if f.reply != nil {
		if p, from := f.reply(b, a); p != nil {
			f.queue <- struct {
				b []byte
				a net.Addr
			}{p, from}
		}
	}
	return len(b), nil
}

func (f *fakeICMP) ReadFrom(buf []byte) (int, net.Addr, error) {
	f.mu.Lock()
	dl := f.dl
	f.mu.Unlock()
	wait := time.Until(dl)
	if dl.IsZero() {
		wait = time.Hour
	}
	select {
	case m := <-f.queue:
		return copy(buf, m.b), m.a, nil
	case <-time.After(wait):
		return 0, nil, timeoutErr{}
	}
}

func (f *fakeICMP) SetReadDeadline(t time.Time) error {
	f.mu.Lock()
	f.dl = t
	f.mu.Unlock()
	return nil
}
func (f *fakeICMP) Close() error { f.mu.Lock(); f.closed = true; f.mu.Unlock(); return nil }

func echoBack(req []byte, to net.Addr) ([]byte, net.Addr) { return replyTo(req), to }

func probe(f *fakeICMP, addr string) *ICMPGateway {
	return &ICMPGateway{Addr: netip.MustParseAddr(addr), Timeout: 600 * time.Millisecond, Listen: func(bool) (icmpConn, error) { return f, nil }}
}

func TestAGatewayThatAnswersIsReachable(t *testing.T) {
	f := newFake(echoBack)
	if !probe(f, "192.0.2.1").Reachable(context.Background()) {
		t.Error("not reachable")
	}
	if len(f.writes) != 1 || !f.closed {
		t.Errorf("%d writes, closed %v", len(f.writes), f.closed)
	}
	if ua, ok := f.to[0].(*net.IPAddr); !ok || ua.IP.String() != "192.0.2.1" {
		t.Errorf("%v", f.to[0])
	}
	f6 := newFake(echoBack)
	if !probe(f6, "2001:db8::1").Reachable(context.Background()) {
		t.Error("v6 not reachable")
	}
	if f6.writes[0][0] != 128 {
		t.Errorf("% x", f6.writes[0])
	}
}

func TestAGatewayThatIsSilentIsTriedThreeTimesAndIsNotReachable(t *testing.T) {
	f := newFake(nil)
	start := time.Now()
	if probe(f, "192.0.2.1").Reachable(context.Background()) {
		t.Error("reachable")
	}
	if len(f.writes) != 3 {
		t.Errorf("%d requests", len(f.writes))
	}
	if d := time.Since(start); d > 900*time.Millisecond || d < 500*time.Millisecond {
		t.Errorf("took %v", d)
	}
}

func TestAnAnswerToTheFirstRequestThatComesLateStillCounts(t *testing.T) {
	// the reply to the first request arrives while the second is waited for
	var first []byte
	var f *fakeICMP
	f = newFake(func(req []byte, to net.Addr) ([]byte, net.Addr) {
		if first == nil {
			first = req
			return nil, nil
		}
		if len(f.writes) == 2 { // on the second write answer the first one
			b, a := echoBack(first, to)
			return b, a
		}
		return nil, nil
	})
	if !probe(f, "192.0.2.1").Reachable(context.Background()) {
		t.Error("a late answer was refused")
	}
}

func TestAnAnswerFromAnotherAddressOrOfAnotherIDIsNotAnAnswer(t *testing.T) {
	other := &net.IPAddr{IP: net.ParseIP("192.0.2.99")}
	f := newFake(func(req []byte, to net.Addr) ([]byte, net.Addr) {
		b, _ := echoBack(req, to)
		return b, other
	})
	if probe(f, "192.0.2.1").Reachable(context.Background()) {
		t.Error("an answer from another host was taken")
	}
	g := newFake(func(req []byte, to net.Addr) ([]byte, net.Addr) {
		b, a := echoBack(req, to)
		b[4]++            // another id
		b[2], b[3] = 0, 0 // the checksum is made again, so only the id is wrong
		cs := icmpChecksum(b)
		b[2], b[3] = byte(cs>>8), byte(cs) //nolint:gosec // the two bytes of a 16-bit checksum
		return b, a
	})
	if probe(g, "192.0.2.1").Reachable(context.Background()) {
		t.Error("an answer with another id was taken")
	}
}

func TestAProbeThatCannotListenOrIsCancelledIsNotReachable(t *testing.T) {
	g := &ICMPGateway{Addr: netip.MustParseAddr("192.0.2.1"), Timeout: time.Second, Listen: func(bool) (icmpConn, error) { return nil, errors.New("needs CAP_NET_RAW") }}
	if g.Reachable(context.Background()) {
		t.Error("reachable without a socket")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := newFake(echoBack)
	start := time.Now()
	if probe(f, "192.0.2.1").Reachable(ctx) || time.Since(start) > time.Second {
		t.Error("a cancelled probe answered or waited")
	}
	for _, a := range []string{"0.0.0.0", "::", "127.0.0.1", "224.0.0.1", "::1", "169.254.1.1", "fe80::1", "2001:db8::1%eth0", "::ffff:192.0.2.1"} {
		if probe(newFake(echoBack), a).Reachable(context.Background()) {
			t.Errorf("%s: probed an address that cannot be a gateway", a)
		}
	}
	if (&ICMPGateway{Addr: netip.MustParseAddr("192.0.2.1"), Timeout: time.Second}).Reachable(context.Background()) {
		// without a Listen it uses the raw socket, which a test does not have: it must say no, not panic
		t.Log("a raw socket was available")
	}
	if (&ICMPGateway{}).Reachable(context.Background()) {
		t.Error("an empty probe answered")
	}
}

func TestEachProbeUsesAnIDOfItsOwn(t *testing.T) {
	ids := map[uint16]bool{}
	for i := 0; i < 20; i++ {
		f := newFake(nil)
		g := probe(f, "192.0.2.1")
		g.Timeout = 30 * time.Millisecond
		g.Reachable(context.Background())
		ids[uint16(f.writes[0][4])<<8|uint16(f.writes[0][5])] = true
	}
	if len(ids) < 10 {
		t.Errorf("%d different ids in 20 probes", len(ids))
	}
}

func TestTheDefaultTimeIsNineHundredMilliseconds(t *testing.T) {
	f := newFake(nil)
	g := probe(f, "192.0.2.1")
	g.Timeout = 0
	start := time.Now()
	g.Reachable(context.Background())
	if d := time.Since(start); d < 800*time.Millisecond || d > 1300*time.Millisecond {
		t.Errorf("%v", d)
	}
}

func TestACancelledContextDoesNotOpenASocketAndOneThatEndsStopsTheWait(t *testing.T) {
	opened := 0
	g := &ICMPGateway{Addr: netip.MustParseAddr("192.0.2.1"), Timeout: time.Second, Listen: func(bool) (icmpConn, error) { opened++; return newFake(nil), nil }}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g.Reachable(ctx)
	if opened != 0 {
		t.Errorf("%d sockets", opened)
	}
	g.Timeout = 30 * time.Second
	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	start := time.Now()
	if g.Reachable(ctx2) || time.Since(start) > time.Second {
		t.Errorf("waited %v", time.Since(start))
	}
}

func TestAnAnswerWithAnotherPayloadIsNotAnAnswerAndALaterRightOneIs(t *testing.T) {
	n := 0
	f := newFake(func(req []byte, to net.Addr) ([]byte, net.Addr) {
		n++
		if n == 1 { // a wrong answer first, in the same window
			b := replyTo(req)
			b[len(b)-1] ^= 1
			b[2], b[3] = 0, 0
			c := icmpChecksum(b)
			b[2], b[3] = byte(c>>8), byte(c) //nolint:gosec // the two bytes of a 16-bit checksum
			return b, to
		}
		return replyTo(req), to
	})
	g := probe(f, "192.0.2.1")
	if !g.Reachable(context.Background()) || len(f.writes) != 2 {
		t.Errorf("%d requests", len(f.writes))
	}
}

func TestATinyTimeoutIsTheDefault(t *testing.T) {
	f := newFake(nil)
	g := probe(f, "192.0.2.1")
	g.Timeout = 2 * time.Nanosecond
	start := time.Now()
	g.Reachable(context.Background())
	if d := time.Since(start); d < 800*time.Millisecond {
		t.Errorf("%v: a probe with no time to wait answered", d)
	}
}

func TestTheRequestsOfAProbeShareANonceThatIsNotFixed(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 5; i++ {
		f := newFake(nil)
		g := probe(f, "192.0.2.1")
		g.Timeout = 30 * time.Millisecond
		g.Reachable(context.Background())
		a, b := f.writes[0][8:], f.writes[1][8:]
		if string(a) != string(b) || len(a) != len(echoPayload)+16 {
			t.Fatalf("% x / % x", a, b)
		}
		seen[string(a)] = true
	}
	if len(seen) != 5 {
		t.Errorf("%d different nonces in 5 probes", len(seen))
	}
}

// The gateway is on the link: a packet that has to be routed (because the interface or its route went, and a default route elsewhere would carry it) must die at the
// first hop, so that a router that can reach the gateway's address cannot answer for it.
func TestTheProbeSocketIsLimitedToTheFirstHop(t *testing.T) {
	for _, c := range []struct {
		network, addr string
		v6            bool
	}{{"udp4", "127.0.0.1:0", false}, {"udp6", "[::1]:0", true}} {
		lc := net.ListenConfig{Control: firstHopOnly(c.v6)}
		pc, err := lc.ListenPacket(context.Background(), c.network, c.addr)
		if err != nil {
			t.Logf("%s: %v", c.network, err)
			continue
		}
		rc, err := pc.(*net.UDPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		got := -1
		if err := rc.Control(func(fd uintptr) { got = hopLimitOf(c.v6, fd) }); err != nil {
			t.Fatal(err)
		}
		_ = pc.Close()
		if got != 1 {
			t.Errorf("%s: hop limit %d", c.network, got)
		}
	}
}

func hopLimitOf(v6 bool, fd uintptr) int {
	if v6 {
		v, _ := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS) //nolint:gosec // a file descriptor
		return v
	}
	v, _ := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL) //nolint:gosec // a file descriptor
	return v
}
