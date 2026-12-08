// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// testConfig is a small run of the caller straight against the trunk over loopback.
func testConfig() Config {
	return Config{LocalIP: loop, Number: "15551234567", CPS: 100, Concurrent: 100, Calls: 10,
		Hold: 300 * time.Millisecond, Media: true, T1: 50 * time.Millisecond, Drain: 60 * time.Millisecond, Senders: 2}
}

func runTest(t *testing.T, cfg Config) *Report {
	t.Helper()
	g, err := newGenerator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	if !g.cfg.SBC.IsValid() {
		g.cfg.SBC = g.trunkAddr()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return g.run(ctx)
}

func TestCallsComplete(t *testing.T) {
	cfg := testConfig()
	cfg.Calls = 20
	r := runTest(t, cfg)
	if r.Attempted != 20 || r.Answered != 20 || r.Failed != 0 || r.Timeouts != 0 || r.BYEsFailed != 0 || r.SilentStreams != 0 || !r.OK() {
		t.Fatalf("%+v", r)
	}
	if r.PeakConcurrent < 10 || r.PeakConcurrent > 20 {
		t.Errorf("peak %d", r.PeakConcurrent)
	}
	if r.Setup.P50 <= 0 || r.Setup.P95 < r.Setup.P50 || r.Setup.P99 < r.Setup.P95 {
		t.Errorf("setup %+v", r.Setup)
	}
	// 20 calls x 2 directions x about 15 packets
	if r.RTP.Sent < 400 || r.RTP.Received != r.RTP.Sent || r.RTP.LostPercent != 0 || r.RTP.Foreign != 0 {
		t.Errorf("rtp %+v", r.RTP)
	}
	if len(r.Unexpected) != 0 {
		t.Errorf("unexpected %v", r.Unexpected)
	}
}

func TestMediaOff(t *testing.T) {
	cfg := testConfig()
	cfg.Media = false
	r := runTest(t, cfg)
	if r.Answered != 10 || r.RTP.Sent != 0 || r.SilentStreams != 0 || !r.OK() {
		t.Fatalf("%+v", r)
	}
}

func TestRejectingTrunkIsCountedByStatus(t *testing.T) {
	cfg := testConfig()
	cfg.reject = 486
	r := runTest(t, cfg)
	if r.Attempted != 10 || r.Answered != 0 || r.Failed != 10 || r.FailuresByStatus["486"] != 10 || r.Timeouts != 0 || r.SilentStreams != 0 || r.OK() {
		t.Fatalf("%+v", r)
	}
	if len(r.Unexpected) != 0 {
		t.Errorf("the ACK of a refusal and its retransmissions are expected: %v", r.Unexpected)
	}
}

// lossy drops the first copy of every distinct message it is asked to send, or every message drop says.
type lossy struct {
	packetConn
	mu   sync.Mutex
	seen map[string]bool
	drop func(*message) bool
}

func (l *lossy) WriteToUDPAddrPort(b []byte, to netip.AddrPort) (int, error) {
	m, err := parseMessage(b)
	if err != nil {
		return l.packetConn.WriteToUDPAddrPort(b, to)
	}
	if l.drop != nil {
		if l.drop(m) {
			return len(b), nil
		}
		return l.packetConn.WriteToUDPAddrPort(b, to)
	}
	first, _, _ := strings.Cut(string(b), "\r\n")
	key := first + m.get("Call-ID") + m.get("CSeq")
	l.mu.Lock()
	dup := l.seen[key]
	l.seen[key] = true
	l.mu.Unlock()
	if !dup {
		return len(b), nil
	}
	return l.packetConn.WriteToUDPAddrPort(b, to)
}

func TestLostDatagramsAreRetransmitted(t *testing.T) {
	cfg := testConfig()
	cfg.Hold = 800 * time.Millisecond
	cfg.wrap = func(_ string, c packetConn) packetConn { return &lossy{packetConn: c, seen: map[string]bool{}} }
	r := runTest(t, cfg)
	if r.Answered != 10 || r.Failed != 0 || r.BYEsFailed != 0 || r.NoACK != 0 || r.SilentStreams != 0 || !r.OK() {
		t.Fatalf("%+v", r)
	}
	if r.Retransmissions < 30 {
		t.Errorf("retransmissions %d", r.Retransmissions)
	}
}

func dropping(role string, drop func(*message) bool) func(string, packetConn) packetConn {
	return func(r string, c packetConn) packetConn {
		if r != role {
			return c
		}
		return &lossy{packetConn: c, drop: drop}
	}
}

func TestNoAnswerIsATimeout(t *testing.T) {
	cfg := testConfig()
	cfg.T1 = 10 * time.Millisecond
	cfg.wrap = dropping("trunk", func(*message) bool { return true })
	r := runTest(t, cfg)
	if r.Timeouts != 10 || r.Failed != 10 || r.Answered != 0 || r.OK() {
		t.Fatalf("%+v", r)
	}
}

func TestRingingTooLongIsCancelled(t *testing.T) {
	cfg := testConfig()
	cfg.Calls = 3
	cfg.ring = 5 * time.Second
	cfg.SetupTimeout = 300 * time.Millisecond
	start := time.Now()
	r := runTest(t, cfg)
	if r.Timeouts != 3 || r.Failed != 3 || r.Answered != 0 || len(r.Unexpected) != 0 {
		t.Fatalf("%+v", r)
	}
	if time.Since(start) > 4*time.Second {
		t.Error("the CANCEL did not end the calls")
	}
}

func TestUnansweredBYEIsCounted(t *testing.T) {
	cfg := testConfig()
	cfg.Calls = 3
	cfg.T1 = 10 * time.Millisecond
	cfg.wrap = dropping("caller", func(m *message) bool { return m.method == "BYE" })
	r := runTest(t, cfg)
	if r.Answered != 3 || r.BYEsFailed != 3 || r.Failed != 3 || r.OK() {
		t.Fatalf("%+v", r)
	}
}

func TestMissingACKIsCountedAndTheCallIsEnded(t *testing.T) {
	cfg := testConfig()
	cfg.Calls = 3
	cfg.T1 = 10 * time.Millisecond
	cfg.Hold = 3 * time.Second
	cfg.wrap = dropping("caller", func(m *message) bool { return m.method == "ACK" })
	start := time.Now()
	r := runTest(t, cfg)
	if r.NoACK != 3 || r.DroppedByFarEnd != 3 || r.Failed != 3 || r.OK() {
		t.Fatalf("%+v", r)
	}
	if time.Since(start) > 2500*time.Millisecond {
		t.Error("the far end's BYE did not end the calls")
	}
}

func TestOneWayAudioIsCounted(t *testing.T) {
	cfg := testConfig()
	cfg.Calls = 4
	cfg.trunkMute = true
	r := runTest(t, cfg)
	if r.Answered != 4 || r.Failed != 0 || r.SilentStreams != 4 || r.OK() {
		t.Fatalf("%+v", r)
	}
}

func TestConcurrencyIsCapped(t *testing.T) {
	cfg := testConfig()
	cfg.CPS, cfg.Concurrent, cfg.Calls, cfg.Hold = 1000, 3, 12, 100*time.Millisecond
	r := runTest(t, cfg)
	if r.Answered != 12 || r.PeakConcurrent != 3 || r.Generator.HeldAtCap == 0 || !r.OK() {
		t.Fatalf("%+v", r)
	}
}

func TestRunTimeEndsTheStartingOfCalls(t *testing.T) {
	cfg := testConfig()
	cfg.Calls, cfg.Duration, cfg.CPS = 0, 500*time.Millisecond, 20
	r := runTest(t, cfg)
	if r.Attempted < 8 || r.Attempted > 11 || r.Answered != r.Attempted || !r.OK() {
		t.Fatalf("%+v", r)
	}
}

func TestInterruptHangsUpTheCallsThatAreUp(t *testing.T) {
	cfg := testConfig()
	cfg.Calls, cfg.Hold = 5, time.Minute
	g, err := newGenerator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	g.cfg.SBC = g.trunkAddr()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	r := g.run(ctx)
	if time.Since(start) > 3*time.Second || r.Answered != 5 || r.BYEsFailed != 0 || r.Failed != 0 {
		t.Fatalf("after %v: %+v", time.Since(start), r)
	}
}

func TestDatagramsFromStrangersAndGarbageAreCounted(t *testing.T) {
	cfg := testConfig()
	cfg.Calls, cfg.Hold = 2, 500*time.Millisecond
	g, err := newGenerator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	g.cfg.SBC = g.trunkAddr()
	for _, to := range []netip.AddrPort{g.callerAddr(), g.trunkAddr()} {
		c, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)), net.UDPAddrFromAddrPort(to))
		if err != nil {
			t.Fatal(err)
		}
		for _, junk := range []string{"junk", "SIP/2.0 200 OK\r\nCall-ID: nobody\r\nCSeq: 1 INVITE\r\n\r\n",
			"BYE sip:x SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bKq\r\nFrom: <sip:a@h>;tag=1\r\nTo: <sip:b@h>;tag=2\r\nCall-ID: nobody\r\nCSeq: 2 BYE\r\n\r\n"} {
			_, _ = c.Write([]byte(junk))
		}
		_ = c.Close()
	}
	r := g.run(context.Background())
	total := 0
	for _, n := range r.Unexpected {
		total += n
	}
	if total != 6 || r.Answered != 2 || r.Failed != 0 {
		t.Fatalf("%+v", r)
	}
}

// Only the SBC may make the generator answer or send audio anywhere.
func TestOnlyTheSBCIsListenedTo(t *testing.T) {
	cfg := testConfig()
	cfg.SBC = netip.MustParseAddrPort("192.0.2.1:5060")
	g, err := newGenerator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	c, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)), net.UDPAddrFromAddrPort(g.trunkAddr()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = c.Write([]byte("INVITE sip:x SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bKq\r\nFrom: <sip:a@h>;tag=1\r\nTo: <sip:b@h>\r\nCall-ID: s\r\nCSeq: 1 INVITE\r\nContact: <sip:a@h>\r\n\r\n"))
	_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	var buf [2000]byte
	if n, err := c.Read(buf[:]); err == nil {
		t.Fatalf("answered a stranger: %s", buf[:n])
	}
	if g.stats.unexpectedCount("datagram not from the SBC") != 1 {
		t.Error("not counted")
	}
}

// A hand written far end checks the wire: route set, remote target, tags, and a new Via branch for every transaction.
func TestDialogUsesRecordRouteAndContact(t *testing.T) {
	peer, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	cfg := testConfig()
	cfg.Calls, cfg.Media = 2, false
	cfg.SBC = peer.LocalAddr().(*net.UDPAddr).AddrPort()
	g, err := newGenerator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	var mu sync.Mutex
	var got []*message
	go func() {
		var buf [4096]byte
		for {
			n, from, err := peer.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			m, err := parseMessage(buf[:n])
			if err != nil {
				continue
			}
			mu.Lock()
			got = append(got, m)
			mu.Unlock()
			if m.method == "ACK" {
				continue
			}
			to := m.get("To")
			if tagOf(to) == "" {
				to += ";tag=far"
			}
			ok := "SIP/2.0 200 OK\r\nVia: " + m.get("Via") + "\r\nRecord-Route: <sip:p2;lr>, <sip:p1;lr>\r\nFrom: " + m.get("From") + "\r\nTo: " + to +
				"\r\nCall-ID: " + m.get("Call-ID") + "\r\nCSeq: " + m.get("CSeq") + "\r\nContact: <sip:target@192.0.2.7:1234>\r\nContent-Length: 0\r\n\r\n"
			_, _ = peer.WriteToUDPAddrPort([]byte(ok), from)
			if m.method == "INVITE" { // a retransmitted 200 must be acknowledged again
				_, _ = peer.WriteToUDPAddrPort([]byte(ok), from)
			}
		}
	}()
	r := g.run(context.Background())
	if r.Answered != 2 || r.BYEsFailed != 0 {
		t.Fatalf("%+v", r)
	}
	mu.Lock()
	defer mu.Unlock()
	branches, callIDs, fromTags, counts := map[string]string{}, map[string]bool{}, map[string]bool{}, map[string]int{}
	for _, m := range got {
		counts[m.method]++
		callIDs[m.get("Call-ID")] = true
		fromTags[tagOf(m.get("From"))] = true
		b := branchOf(m.get("Via"))
		if !strings.HasPrefix(b, "z9hG4bK") {
			t.Errorf("branch %q", b)
		}
		key := m.method + m.get("Call-ID")
		if other, ok := branches[b]; ok && other != key {
			t.Errorf("branch %q used by %s and %s", b, other, key)
		}
		branches[b] = key
		if m.method == "INVITE" {
			if m.ruri != "sip:15551234567@"+cfg.SBC.String() || mediaOf(m) == "" || uriOf(m.get("Contact")) != "sip:loadgen@"+g.callerAddr().String() {
				t.Errorf("INVITE %s contact %s sdp %q", m.ruri, m.get("Contact"), m.body)
			}
			continue
		}
		if m.ruri != "sip:target@192.0.2.7:1234" {
			t.Errorf("%s Request-URI %s", m.method, m.ruri)
		}
		if r := strings.Join(m.list("Route"), ","); r != "<sip:p1;lr>,<sip:p2;lr>" {
			t.Errorf("%s route set %s", m.method, r)
		}
		if tagOf(m.get("To")) != "far" {
			t.Errorf("%s To %s", m.method, m.get("To"))
		}
	}
	if len(callIDs) != 2 || len(fromTags) != 2 || counts["INVITE"] != 2 || counts["ACK"] != 4 || counts["BYE"] != 2 {
		t.Errorf("call-ids %d tags %d %v", len(callIDs), len(fromTags), counts)
	}
}

func mediaOf(m *message) string {
	a, ok := mediaAddress(m.body)
	if !ok {
		return ""
	}
	return a.String()
}
