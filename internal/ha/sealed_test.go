// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// recListener records every byte that crosses its connections, in both directions.
type recListener struct {
	net.Listener
	mu  sync.Mutex
	buf bytes.Buffer
}

type recConn struct {
	net.Conn
	l *recListener
}

func (l *recListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &recConn{Conn: c, l: l}, nil
}

func (c *recConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.l.mu.Lock()
	c.l.buf.Write(p[:n])
	c.l.mu.Unlock()
	return n, err
}

func (c *recConn) Write(p []byte) (int, error) {
	c.l.mu.Lock()
	c.l.buf.Write(p)
	c.l.mu.Unlock()
	return c.Conn.Write(p)
}

func (l *recListener) bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.buf.Bytes()...)
}

func startRecSync(t *testing.T, key []byte) (*recListener, *syncRig) {
	t.Helper()
	ln, err := listenLocal()
	if err != nil {
		t.Fatal(err)
	}
	rl := &recListener{Listener: ln}
	r := &syncRig{ln: ln, addr: ln.Addr().(*net.TCPAddr).AddrPort(), done: make(chan error, 1), got: make(chan []byte, 8)}
	s := &SyncServer{Key: key, Peer: netip.MustParseAddr("127.0.0.1"), Self: 2, PeerID: 1, Handle: func(_ context.Context, req []byte) ([]byte, error) {
		r.got <- append([]byte(nil), req...)
		return []byte("answer-" + strings.Repeat("Z", 20)), nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = ln.Close() })
	go func() { r.done <- s.Serve(ctx, rl) }()
	return rl, r
}

func TestSealedRoundTripHandlerSeesThePlaintextWithTheClassByte(t *testing.T) {
	k := syncKey(1)
	_, r := startRecSync(t, k)
	c := &SyncClient{Key: k, Self: 1, PeerID: 2, Peer: r.addr, Timeout: 5 * time.Second}
	out, err := c.Call(context.Background(), append([]byte{SealedClass}, "the-secret-hash-material"...))
	if err != nil || string(out) != "answer-"+strings.Repeat("Z", 20) {
		t.Fatalf("got %q, %v", out, err)
	}
	got := <-r.got
	if got[0] != SealedClass || string(got[1:]) != "the-secret-hash-material" {
		t.Fatalf("the handler was given %q", got)
	}
}

func TestSealedFramesCarryNoPlaintextOnTheWire(t *testing.T) {
	k := syncKey(1)
	rl, r := startRecSync(t, k)
	c := &SyncClient{Key: k, Self: 1, PeerID: 2, Peer: r.addr, Timeout: 5 * time.Second}
	secret := "the-secret-hash-material-0123456789"
	if _, err := c.Call(context.Background(), append([]byte{SealedClass}, secret...)); err != nil {
		t.Fatal(err)
	}
	w := rl.bytes()
	if bytes.Contains(w, []byte(secret)) || bytes.Contains(w, []byte("the-secret")) {
		t.Fatal("the request crossed the link in the clear")
	}
	if bytes.Contains(w, []byte("answer-ZZZZ")) {
		t.Fatal("the answer to a sealed request crossed the link in the clear")
	}
	// an ordinary request stays as it was (only authenticated)
	if _, err := c.Call(context.Background(), []byte(`{"op":"calls"}`)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rl.bytes(), []byte(`{"op":"calls"}`)) {
		t.Fatal("the plain class changed form")
	}
}

func TestSealedNonceIsFreshForEveryFrame(t *testing.T) {
	ks := bytes.Repeat([]byte{5}, 32)
	a, err := sealPayload(ks, 0, ids(1, 2), []byte("same"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := sealPayload(ks, 0, ids(1, 2), []byte("same"))
	if bytes.Equal(a, b) || bytes.Equal(a[1:1+sealNonce], b[1:1+sealNonce]) {
		t.Fatal("two seals of the same text share a nonce")
	}
}

func TestSealedOpenBindsKeySequenceDirectionAndIDs(t *testing.T) {
	ks := bytes.Repeat([]byte{5}, 32)
	p, _ := sealPayload(ks, 0, ids(1, 2), []byte("data"))
	if got, err := openPayload(ks, 0, ids(1, 2), p); err != nil || string(got) != "data" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := openPayload(ks, 1, ids(1, 2), p); err == nil {
		t.Fatal("a request frame opened as an answer (reflected)")
	}
	if _, err := openPayload(ks, 0, ids(2, 1), p); err == nil {
		t.Fatal("opened under other ids")
	}
	if _, err := openPayload(bytes.Repeat([]byte{6}, 32), 0, ids(1, 2), p); err == nil {
		t.Fatal("opened under another session key")
	}
	t2 := append([]byte(nil), p...)
	t2[len(t2)-1] ^= 1
	if _, err := openPayload(ks, 0, ids(1, 2), t2); err == nil {
		t.Fatal("a changed frame opened")
	}
	if _, err := openPayload(ks, 0, ids(1, 2), p[:sealNonce]); err == nil {
		t.Fatal("a short frame opened")
	}
	if _, err := openPayload(ks, 0, ids(1, 2), nil); err == nil {
		t.Fatal("an empty frame opened")
	}
}

func TestSealedKeyIsNotTheMACKey(t *testing.T) {
	ks := bytes.Repeat([]byte{5}, 32)
	if bytes.Equal(sealKey(ks, 0), ks) || bytes.Equal(sealKey(ks, 0), sealKey(ks, 1)) {
		t.Fatal("the cipher key is the session key, or the same both ways")
	}
	if bytes.Equal(sealKey(ks, 0), syncSubkey(ks)) {
		t.Fatal("keys not separated")
	}
}

func TestSealedBadClassFrameIsRefusedAndNeverReachesTheHandler(t *testing.T) {
	k := syncKey(1)
	r := startSync(t, k, netip.MustParseAddr("127.0.0.1"))
	c, ks := rawHandshake(t, r.addr, k)
	defer func() { _ = c.Close() }()
	payload := append([]byte{SealedClass}, bytes.Repeat([]byte{9}, 60)...) // authentic by MAC, but not a sealed frame
	l := lenBytes(len(payload))
	frame := append(append(append([]byte(nil), l...), payload...), syncMAC(ks, []byte{0}, l, payload)...)
	_, _ = c.Write(frame)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if n, _ := c.Read(make([]byte, 16)); n != 0 {
		t.Fatal("answered a sealed frame that does not open")
	}
	select {
	case <-r.got:
		t.Fatal("the handler ran")
	default:
	}
}

func TestSealedReplayOnANewConnectionDoesNotReachTheHandler(t *testing.T) {
	k := syncKey(1)
	rl, r := startRecSync(t, k)
	c := &SyncClient{Key: k, Self: 1, PeerID: 2, Peer: r.addr, Timeout: 5 * time.Second}
	if _, err := c.Call(context.Background(), append([]byte{SealedClass}, "once"...)); err != nil {
		t.Fatal(err)
	}
	<-r.got
	all := rl.bytes()
	// the client's side of the exchange: after the server's 16-byte nonce, its proof, then the request frame
	clientPart := all[syncNonce:] // proof (nonce+MAC), server proof, ... : replay all of it at a fresh connection
	conn, err := dialLocal(r.addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = io.ReadFull(conn, make([]byte, syncNonce))
	_, _ = conn.Write(clientPart)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = io.ReadAll(conn)
	select {
	case got := <-r.got:
		t.Fatalf("a recorded sealed request was taken again: %q", got)
	default:
	}
}

func TestSealedClientRefusesAnUnsealedAnswerToASealedRequest(t *testing.T) {
	k := syncKey(1)
	ln, _ := listenLocal()
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		ns := bytes.Repeat([]byte{7}, syncNonce)
		_, _ = c.Write(ns)
		proof := make([]byte, syncNonce+sha256.Size)
		_, _ = io.ReadFull(c, proof)
		sk := syncSubkey(k)
		nc := proof[:syncNonce]
		_, _ = c.Write(syncMAC(sk, []byte("s"), ids(1, 2), ns, nc))
		ks := sessionKey(sk, 1, 2, ns, nc)
		if _, err := readFrame(c, ks, 0, MaxSyncFrame); err != nil {
			return
		}
		_ = writeFrame(c, ks, 1, append([]byte{answerOK}, "plain answer"...)) // a downgrade
	}()
	c := &SyncClient{Key: k, Self: 1, PeerID: 2, Peer: ln.Addr().(*net.TCPAddr).AddrPort(), Timeout: 3 * time.Second}
	if out, err := c.Call(context.Background(), append([]byte{SealedClass}, "x"...)); err == nil {
		t.Fatalf("an unsealed answer to a sealed request was taken: %q", out)
	}
}

func TestSealedRequestOverTheLimitIsRefusedBeforeSending(t *testing.T) {
	k := syncKey(1)
	c := &SyncClient{Key: k, Self: 1, PeerID: 2, Peer: netip.MustParseAddrPort("127.0.0.1:9"), Timeout: time.Second}
	big := append([]byte{SealedClass}, bytes.Repeat([]byte("a"), MaxSyncFrame)...)
	if _, err := c.Call(context.Background(), big); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("got %v", err)
	}
}

func TestSealedRefusalReasonStaysAReason(t *testing.T) {
	k := syncKey(1)
	ln, _ := listenLocal()
	defer func() { _ = ln.Close() }()
	s := &SyncServer{Key: k, Peer: netip.MustParseAddr("127.0.0.1"), Self: 2, PeerID: 1, Handle: func(context.Context, []byte) ([]byte, error) {
		return nil, io.ErrUnexpectedEOF
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx, ln) }()
	c := &SyncClient{Key: k, Self: 1, PeerID: 2, Peer: ln.Addr().(*net.TCPAddr).AddrPort(), Timeout: 3 * time.Second}
	_, err := c.Call(context.Background(), append([]byte{SealedClass}, "x"...))
	var re *SyncRefused
	if !errors.As(err, &re) {
		t.Fatalf("got %v", err)
	}
}

func TestRelayCarriesASealedRequestAsPlainTextToTheManagementServiceOfTheStandbyOnly(t *testing.T) {
	k := syncKey(1)
	got := make(chan []byte, 4)
	a, _ := twoRelays(t, k, k, func(_ context.Context, req []byte) ([]byte, error) {
		got <- append([]byte(nil), req...)
		return []byte(`{"status":"adopted"}`), nil
	})
	out, err := LocalCall(context.Background(), a.out, 1234, append([]byte{SealedClass}, `{"op":"auth"}`...), 10*time.Second)
	if err != nil || string(out) != `{"status":"adopted"}` {
		t.Fatalf("%q %v", out, err)
	}
	if r := <-got; r[0] != SealedClass || string(r[1:]) != `{"op":"auth"}` {
		t.Fatalf("the standby's management service was given %q", r)
	}
	// a request that is not sealed never carries the class byte to the management service
	if _, err := LocalCall(context.Background(), a.out, 1234, []byte(`{"op":"calls"}`), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if r := <-got; r[0] == SealedClass {
		t.Fatal("a plain request arrived as a sealed one")
	}
}
