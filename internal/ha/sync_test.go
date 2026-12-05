// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func listenLocal() (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
}

func dialLocal(addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: 3 * time.Second}
	return d.DialContext(context.Background(), "tcp", addr)
}

func syncKey(b byte) []byte {
	k := make([]byte, KeySize)
	for i := range k {
		k[i] = b + byte(i)
	}
	return k
}

type syncRig struct {
	ln   net.Listener
	addr netip.AddrPort
	done chan error
	got  chan []byte
}

// startSync serves on loopback with the handler answering "re:" plus the request.
func startSync(t *testing.T, key []byte, peer netip.Addr) *syncRig {
	t.Helper()
	ln, err := listenLocal()
	if err != nil {
		t.Fatal(err)
	}
	r := &syncRig{ln: ln, addr: ln.Addr().(*net.TCPAddr).AddrPort(), done: make(chan error, 1), got: make(chan []byte, 8)}
	s := &SyncServer{Key: key, Peer: peer, Self: 2, PeerID: 1, Handle: func(_ context.Context, req []byte) ([]byte, error) {
		r.got <- append([]byte(nil), req...)
		return append([]byte("re:"), req...), nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = ln.Close() })
	go func() { r.done <- s.Serve(ctx, ln) }()
	return r
}

func TestSyncRoundTrip(t *testing.T) {
	k := syncKey(1)
	r := startSync(t, k, netip.MustParseAddr("127.0.0.1"))
	c := &SyncClient{Key: k, Self: 1, PeerID: 2, Peer: r.addr, Timeout: 5 * time.Second}
	out, err := c.Call(context.Background(), []byte("hello"))
	if err != nil || string(out) != "re:hello" {
		t.Fatalf("got %q, %v", out, err)
	}
	if got := <-r.got; string(got) != "hello" {
		t.Fatalf("the handler was given %q", got)
	}
}

func TestSyncEmptyAndLargestRequest(t *testing.T) {
	k := syncKey(1)
	r := startSync(t, k, netip.MustParseAddr("127.0.0.1"))
	c := &SyncClient{Key: k, Self: 1, PeerID: 2, Peer: r.addr, Timeout: 10 * time.Second}
	if out, err := c.Call(context.Background(), nil); err != nil || string(out) != "re:" {
		t.Fatalf("empty: %q, %v", out, err)
	}
	big := bytes.Repeat([]byte("a"), MaxSyncFrame-3)
	if out, err := c.Call(context.Background(), big); err != nil || len(out) != MaxSyncFrame {
		t.Fatalf("largest: %d, %v", len(out), err)
	}
}

func TestSyncRefusesATooBigRequestBeforeSending(t *testing.T) {
	k := syncKey(1)
	r := startSync(t, k, netip.MustParseAddr("127.0.0.1"))
	c := &SyncClient{Key: k, Self: 1, PeerID: 2, Peer: r.addr, Timeout: 5 * time.Second}
	if _, err := c.Call(context.Background(), make([]byte, MaxSyncFrame+1)); err == nil {
		t.Fatal("a request over the limit was sent")
	}
	select {
	case <-r.got:
		t.Fatal("the handler saw it")
	default:
	}
}

func TestSyncWrongKeyIsRefusedBothWays(t *testing.T) {
	r := startSync(t, syncKey(1), netip.MustParseAddr("127.0.0.1"))
	c := &SyncClient{Key: syncKey(2), Self: 1, PeerID: 2, Peer: r.addr, Timeout: 5 * time.Second}
	if _, err := c.Call(context.Background(), []byte("x")); err == nil {
		t.Fatal("a call with the wrong key was answered")
	}
	select {
	case <-r.got:
		t.Fatal("the handler ran for a peer with the wrong key")
	default:
	}
}

func TestSyncClientRefusesAServerWithoutTheKey(t *testing.T) {
	// a server that knows no key still sends a nonce and then a made-up proof
	ln, _ := listenLocal()
	defer func() { _ = ln.Close() }()
	seen := make(chan int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = c.Write(bytes.Repeat([]byte{7}, syncNonce))
		buf := make([]byte, syncNonce+sha256.Size)
		_, _ = io.ReadFull(c, buf)
		_, _ = c.Write(bytes.Repeat([]byte{9}, sha256.Size))
		_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		n, _ := c.Read(make([]byte, 4096)) // the request, if the client was fooled
		seen <- n
	}()
	c := &SyncClient{Key: syncKey(1), Self: 1, PeerID: 2, Peer: ln.Addr().(*net.TCPAddr).AddrPort(), Timeout: 3 * time.Second}
	if _, err := c.Call(context.Background(), []byte("secret")); err == nil {
		t.Fatal("the client took a server that had not proved the key")
	}
	if n := <-seen; n != 0 {
		t.Fatalf("the client sent %d bytes to a server that had not proved the key", n)
	}
}

func TestSyncClientDoesNotSendTheRequestBeforeTheServerProves(t *testing.T) {
	ln, _ := listenLocal()
	defer func() { _ = ln.Close() }()
	seen := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = c.Write(bytes.Repeat([]byte{7}, syncNonce))
		buf := make([]byte, 4096)
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		n, _ := io.ReadFull(c, buf[:syncNonce+sha256.Size])
		_ = n
		_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		m, _ := c.Read(buf) // anything more than the client's proof would be the request
		seen <- buf[:m]
	}()
	c := &SyncClient{Key: syncKey(1), Self: 1, PeerID: 2, Peer: ln.Addr().(*net.TCPAddr).AddrPort(), Timeout: 2 * time.Second}
	_, _ = c.Call(context.Background(), []byte("secret"))
	if got := <-seen; len(got) != 0 {
		t.Fatalf("the client sent %d bytes before the server proved the key", len(got))
	}
}

func TestSyncServerRefusesAnotherSourceAddress(t *testing.T) {
	k := syncKey(1)
	r := startSync(t, k, netip.MustParseAddr("192.0.2.99")) // the peer is not 127.0.0.1
	c := &SyncClient{Key: k, Self: 1, PeerID: 2, Peer: r.addr, Timeout: 3 * time.Second}
	if _, err := c.Call(context.Background(), []byte("x")); err == nil {
		t.Fatal("a call from an address that is not the peer's was served")
	}
	select {
	case <-r.got:
		t.Fatal("the handler ran")
	default:
	}
}

// frameConn is a hand-made peer for the server: it does the handshake properly, then sends what the test wants as the request.
func rawHandshake(t *testing.T, addr netip.AddrPort, key []byte) (net.Conn, []byte) {
	t.Helper()
	c, err := dialLocal(addr.String())
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	ns := make([]byte, syncNonce)
	if _, err := io.ReadFull(c, ns); err != nil {
		t.Fatal(err)
	}
	nc := bytes.Repeat([]byte{5}, syncNonce)
	k := syncSubkey(key)
	m := hmac.New(sha256.New, k)
	m.Write([]byte("c"))
	m.Write(ids(1, 2))
	m.Write(ns)
	m.Write(nc)
	_, _ = c.Write(nc)
	_, _ = c.Write(m.Sum(nil))
	proof := make([]byte, sha256.Size)
	if _, err := io.ReadFull(c, proof); err != nil {
		t.Fatalf("no proof from the server: %v", err)
	}
	s := hmac.New(sha256.New, k)
	s.Write([]byte("sess"))
	s.Write(ids(1, 2))
	s.Write(ns)
	s.Write(nc)
	return c, s.Sum(nil)
}

func TestSyncServerRefusesAnAuthenticFrameOverTheLimit(t *testing.T) {
	k := syncKey(1)
	r := startSync(t, k, netip.MustParseAddr("127.0.0.1"))
	c, ks := rawHandshake(t, r.addr, k)
	defer func() { _ = c.Close() }()
	payload := make([]byte, MaxSyncFrame+1)
	l := lenBytes(len(payload))
	frame := append(append(append([]byte(nil), l...), payload...), syncMAC(ks, []byte{0}, l, payload)...)
	_, _ = c.Write(frame) // properly made, only too long
	buf := make([]byte, 16)
	if n, _ := c.Read(buf); n != 0 {
		t.Fatalf("the server answered a frame that was too long: %d", n)
	}
	select {
	case <-r.got:
		t.Fatal("the handler ran")
	default:
	}
}

func TestSyncServerRefusesABadFrameMAC(t *testing.T) {
	k := syncKey(1)
	r := startSync(t, k, netip.MustParseAddr("127.0.0.1"))
	c, _ := rawHandshake(t, r.addr, k)
	defer func() { _ = c.Close() }()
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], 3)
	_, _ = c.Write(l[:])
	_, _ = c.Write([]byte("abc"))
	_, _ = c.Write(make([]byte, sha256.Size)) // not the MAC
	buf := make([]byte, 16)
	if n, _ := c.Read(buf); n != 0 {
		t.Fatalf("answered a frame with a bad MAC: %d bytes", n)
	}
	select {
	case <-r.got:
		t.Fatal("the handler ran")
	default:
	}
}

func TestSyncFrameFromAnotherSessionIsRefused(t *testing.T) {
	// a frame made for one connection (its session key) is no good on the next: no replay
	k := syncKey(1)
	r := startSync(t, k, netip.MustParseAddr("127.0.0.1"))
	c1, ks1 := rawHandshake(t, r.addr, k)
	_ = c1.Close()
	payload := []byte("replay me")
	l := lenBytes(len(payload))
	frame := append(append(append([]byte(nil), l...), payload...), syncMAC(ks1, []byte{0}, l, payload)...)
	// the second connection has other server nonce, so the same bytes carry a MAC under a different session key
	c2, _ := rawHandshake(t, r.addr, k)
	defer func() { _ = c2.Close() }()
	_, _ = c2.Write(frame)
	buf := make([]byte, 16)
	if n, _ := c2.Read(buf); n != 0 {
		t.Fatal("a frame of an earlier session was answered")
	}
	select {
	case <-r.got:
		t.Fatal("the handler ran for a replayed frame")
	default:
	}
}

func TestSyncSlowPeerIsCutOff(t *testing.T) {
	k := syncKey(1)
	ln, _ := listenLocal()
	defer func() { _ = ln.Close() }()
	s := &SyncServer{Key: k, Peer: netip.MustParseAddr("127.0.0.1"), Self: 2, PeerID: 1, Timeout: 300 * time.Millisecond, Handle: func(context.Context, []byte) ([]byte, error) { return nil, nil }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx, ln) }()
	c, err := dialLocal(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, syncNonce)
	_, _ = io.ReadFull(c, buf) // the nonce, and then we say nothing
	start := time.Now()
	_, err = c.Read(make([]byte, 1))
	if err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("a silent peer was not cut off in time: %v after %v", err, time.Since(start))
	}
}

func TestSyncHandlerErrorGivesAnErrorAnswer(t *testing.T) {
	k := syncKey(1)
	ln, _ := listenLocal()
	defer func() { _ = ln.Close() }()
	s := &SyncServer{Key: k, Peer: netip.MustParseAddr("127.0.0.1"), Self: 2, PeerID: 1, Handle: func(context.Context, []byte) ([]byte, error) {
		return nil, errors.New("not now: " + strings.Repeat("x", 10))
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx, ln) }()
	c := &SyncClient{Key: k, Self: 1, PeerID: 2, Peer: ln.Addr().(*net.TCPAddr).AddrPort(), Timeout: 3 * time.Second}
	_, err := c.Call(context.Background(), []byte("x"))
	var re *SyncRefused
	if !errors.As(err, &re) || !strings.Contains(re.Reason, "not now") {
		t.Fatalf("want a refusal with the reason, got %v", err)
	}
}

func TestSyncServeStopsWithTheContextAndCloses(t *testing.T) {
	ln, _ := listenLocal()
	s := &SyncServer{Key: syncKey(1), Peer: netip.MustParseAddr("127.0.0.1"), Self: 2, PeerID: 1, Handle: func(context.Context, []byte) ([]byte, error) { return nil, nil }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve ended with %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not stop")
	}
}

func TestSyncKeyChecks(t *testing.T) {
	s := &SyncServer{Key: make([]byte, 5), Peer: netip.MustParseAddr("127.0.0.1"), Handle: func(context.Context, []byte) ([]byte, error) { return nil, nil }}
	ln, _ := listenLocal()
	defer func() { _ = ln.Close() }()
	if err := s.Serve(context.Background(), ln); err == nil {
		t.Fatal("a short key was taken")
	}
	s.Key = make([]byte, KeySize)
	if err := s.Serve(context.Background(), ln); err == nil {
		t.Fatal("an all-zero key was taken")
	}
	c := &SyncClient{Key: make([]byte, KeySize), Peer: netip.MustParseAddrPort("127.0.0.1:1")}
	if _, err := c.Call(context.Background(), nil); err == nil {
		t.Fatal("an all-zero key was used by the client")
	}
}

func TestSyncClientDoesNotEvenConnectForATooBigRequest(t *testing.T) {
	ln, _ := listenLocal()
	defer func() { _ = ln.Close() }()
	conns := make(chan struct{}, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			conns <- struct{}{}
			_ = c.Close()
		}
	}()
	c := &SyncClient{Key: syncKey(1), Self: 1, PeerID: 2, Peer: ln.Addr().(*net.TCPAddr).AddrPort(), Timeout: 2 * time.Second}
	if _, err := c.Call(context.Background(), make([]byte, MaxSyncFrame+1)); err == nil {
		t.Fatal("sent")
	}
	select {
	case <-conns:
		t.Fatal("the client connected for a request it would not send")
	case <-time.After(300 * time.Millisecond):
	}
}

func TestSyncANodeCannotBeBouncedBackToItself(t *testing.T) {
	// the same node id on both ends: what A's client sends is what A's own server would accept, so the proofs must name the ends
	k := syncKey(1)
	ln, _ := listenLocal()
	defer func() { _ = ln.Close() }()
	called := make(chan struct{}, 1)
	s := &SyncServer{Key: k, Peer: netip.MustParseAddr("127.0.0.1"), Self: 1, PeerID: 2, Handle: func(context.Context, []byte) ([]byte, error) {
		called <- struct{}{}
		return nil, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx, ln) }()
	// a client that is node 1 talking to a server that is node 1
	c := &SyncClient{Key: k, Self: 1, PeerID: 2, Peer: ln.Addr().(*net.TCPAddr).AddrPort(), Timeout: 3 * time.Second}
	if _, err := c.Call(context.Background(), []byte("x")); err == nil {
		t.Fatal("a node's request was taken by its own server")
	}
	select {
	case <-called:
		t.Fatal("the handler ran")
	default:
	}
}

func TestSyncIDsAreChecked(t *testing.T) {
	for _, ids := range [][2]int{{0, 1}, {1, 1}, {2, 2}, {1, 3}, {3, 2}} {
		c := &SyncClient{Key: syncKey(1), Self: ids[0], PeerID: ids[1], Peer: netip.MustParseAddrPort("127.0.0.1:1")}
		if _, err := c.Call(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "nodes are 1 and 2") {
			t.Errorf("client %v: %v", ids, err)
		}
		s := &SyncServer{Key: syncKey(1), Self: ids[0], PeerID: ids[1], Peer: netip.MustParseAddr("127.0.0.1"), Handle: func(context.Context, []byte) ([]byte, error) { return nil, nil }}
		ln, _ := listenLocal()
		if err := s.Serve(context.Background(), ln); err == nil {
			t.Errorf("server %v taken", ids)
		}
		_ = ln.Close()
	}
}

type fakeAddrConn struct {
	net.Conn
	a net.Addr
}

func (f fakeAddrConn) RemoteAddr() net.Addr { return f.a }

func TestSyncFromPeer(t *testing.T) {
	tcp := func(ip, zone string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Zone: zone, Port: 5} }
	for _, tc := range []struct {
		peer string
		from net.Addr
		want bool
	}{
		{"192.0.2.2", tcp("192.0.2.2", ""), true},
		{"192.0.2.2", tcp("::ffff:192.0.2.2", ""), true},
		{"192.0.2.2", tcp("192.0.2.3", ""), false},
		{"2001:db8::2", tcp("2001:db8::2", ""), true},
		{"2001:db8::2", tcp("2001:db8::3", ""), false},
		{"fe80::2%eth1", tcp("fe80::2", "eth1"), true},
		{"fe80::2%eth1", tcp("fe80::2", "eth2"), false},
		{"fe80::2%eth1", tcp("fe80::2", ""), false},
		{"fe80::2", tcp("fe80::2", "eth1"), false}, // a link-local peer named without its interface
		{"fe80::2", tcp("fe80::2", ""), false},
	} {
		s := &SyncServer{Peer: netip.MustParseAddr(tc.peer)}
		if got := s.fromPeer(fakeAddrConn{a: tc.from}); got != tc.want {
			t.Errorf("peer %s from %v: got %v", tc.peer, tc.from, got)
		}
	}
	if (&SyncServer{Peer: netip.MustParseAddr("192.0.2.2")}).fromPeer(fakeAddrConn{a: &net.UnixAddr{Name: "x", Net: "unix"}}) {
		t.Error("a non-TCP source passed")
	}
}

func TestSyncSilentPeerHoldsTheServerOnlyForTheHandshakeTime(t *testing.T) {
	k := syncKey(1)
	r := startSync(t, k, netip.MustParseAddr("127.0.0.1")) // the default timeout is 15 s
	silent, err := dialLocal(r.addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	c := &SyncClient{Key: k, Self: 1, PeerID: 2, Peer: r.addr, Timeout: 10 * time.Second}
	if _, err := c.Call(context.Background(), []byte("x")); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 6*time.Second {
		t.Fatalf("a silent peer held the server for %v", d)
	}
}

func TestSyncHandlerThatIgnoresItsContextIsTimedOut(t *testing.T) {
	k := syncKey(1)
	ln, _ := listenLocal()
	defer func() { _ = ln.Close() }()
	release := make(chan struct{})
	defer close(release)
	s := &SyncServer{Key: k, Peer: netip.MustParseAddr("127.0.0.1"), Self: 2, PeerID: 1, HandleTimeout: 300 * time.Millisecond, Handle: func(context.Context, []byte) ([]byte, error) {
		<-release
		return nil, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx, ln) }()
	c := &SyncClient{Key: k, Self: 1, PeerID: 2, Peer: ln.Addr().(*net.TCPAddr).AddrPort(), Timeout: 5 * time.Second}
	_, err := c.Call(context.Background(), []byte("x"))
	var re *SyncRefused
	if !errors.As(err, &re) || !strings.Contains(re.Reason, "timed out") {
		t.Fatalf("want a refusal that says timed out, got %v", err)
	}
	// and the server serves the next one
	if _, err := c.Call(context.Background(), []byte("y")); err == nil {
		t.Fatal("the handler is still stuck, the answer should be a timeout again")
	}
}
