// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The replication transport: one request and one answer on a TCP connection between the two nodes, both sides proving that they hold the key of the pair
// before a request is sent or read. It carries opaque bytes; what they mean is for the management service (see docs/HA-REPLICATION.md).
const (
	syncNonce = 16
	// MaxSyncFrame is the most a request, or the body of an answer, may hold: a configuration and some room.
	MaxSyncFrame = config.MaxConfigBytes + 64*1024

	defaultClientTime  = 150 * time.Second // longer than the server's longest: the handshake, a request, a handler and an answer
	defaultSyncTimeout = 15 * time.Second
	handshakeTime      = 3 * time.Second
	defaultHandleTime  = 90 * time.Second
	syncFailPause      = 100 * time.Millisecond

	answerOK      byte = 0
	answerRefused byte = 1
	maxReason          = 300
)

// SyncRefused is an answer that says no, with the reason the other node gave.
type SyncRefused struct{ Reason string }

func (e *SyncRefused) Error() string { return "ha: the peer refused: " + e.Reason }

func checkKey(key []byte) error {
	if len(key) != KeySize {
		return errors.New("ha: the key is 32 bytes")
	}
	zero := true
	for _, b := range key {
		if b != 0 {
			zero = false
		}
	}
	if zero {
		return errors.New("ha: the key is all zeros")
	}
	if bytes.Equal(key, bytes.Repeat(key[:1], KeySize)) {
		return errors.New("ha: the key is one byte repeated")
	}
	return nil
}

// syncSubkey is the key of the replication, derived from the pair's with a label so that no heartbeat can stand for a message of it, or the other way.
func syncSubkey(key []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("osbc-ha-sync-v1"))
	return m.Sum(nil)
}

func syncMAC(key []byte, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// ids names the two ends in every proof, so that a node's own proof can never be taken for its peer's (a connection bounced back to the node that made it).
func ids(client, server int) []byte { return []byte{byte(client), byte(server)} } //nolint:gosec // 1 or 2, checked

func sessionKey(k []byte, client, server int, ns, nc []byte) []byte {
	return syncMAC(k, []byte("sess"), ids(client, server), ns, nc)
}

func checkIDs(self, peer int) error {
	if (self != 1 && self != 2) || (peer != 1 && peer != 2) || self == peer {
		return errors.New("ha: the two nodes are 1 and 2, and this one is not the other")
	}
	return nil
}

func lenBytes(n int) []byte {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(n)) //nolint:gosec // n is checked against the limit by the caller
	return l[:]
}

func writeFrame(c net.Conn, ks []byte, seq byte, payload []byte) error {
	l := lenBytes(len(payload))
	out := make([]byte, 0, 4+len(payload)+sha256.Size)
	out = append(out, l...)
	out = append(out, payload...)
	out = append(out, syncMAC(ks, []byte{seq}, l, payload)...)
	_, err := c.Write(out)
	return err
}

// readFrame reads one frame of at most max payload bytes; a longer one is refused before its body is read.
func readFrame(c net.Conn, ks []byte, seq byte, max int) ([]byte, error) {
	var l [4]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(l[:])
	if n > uint32(max) { //nolint:gosec // max is a small positive limit
		return nil, errors.New("ha: a frame over the limit")
	}
	body := make([]byte, int(n)+sha256.Size)
	if _, err := io.ReadFull(c, body); err != nil {
		return nil, err
	}
	payload, mac := body[:n], body[n:]
	if !hmac.Equal(mac, syncMAC(ks, []byte{seq}, l[:], payload)) {
		return nil, errors.New("ha: a frame that is not authentic")
	}
	return payload, nil
}

// SyncServer answers requests of the peer. It serves one connection at a time, from the peer's address only.
type SyncServer struct {
	Key  []byte
	Peer netip.Addr
	// Self and PeerID are the node ids (1 and 2): they are in every proof.
	Self, PeerID int
	// Handle is given each authentic request; its error goes back as a refusal with its text, so it must not hold anything secret.
	Handle func(ctx context.Context, req []byte) ([]byte, error)
	// Timeout bounds the reading and the writing of one connection (the handshake and the frames); HandleTimeout bounds Handle.
	Timeout       time.Duration
	HandleTimeout time.Duration
	Logf          func(format string, args ...any)
	busy          atomic.Bool // a handler that was timed out may still be running: nothing else is started until it is done
}

// Serve accepts on ln until ctx is done, then closes it. It returns an error only for a key or a setup that is not right.
func (s *SyncServer) Serve(ctx context.Context, ln net.Listener) error {
	if err := checkKey(s.Key); err != nil {
		return err
	}
	if err := checkIDs(s.Self, s.PeerID); err != nil {
		return err
	}
	if s.Handle == nil || !s.Peer.IsValid() {
		return errors.New("ha: the sync server needs a handler and the peer's address")
	}
	to, hto := s.Timeout, s.HandleTimeout
	if to <= 0 {
		to = defaultSyncTimeout
	}
	if hto <= 0 {
		hto = defaultHandleTime
	}
	logf := s.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	k := syncSubkey(s.Key)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-stop:
		}
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}
		if !s.fromPeer(c) {
			_ = c.Close()
			continue
		}
		if err := s.serveOne(ctx, c, k, to, hto); err != nil {
			logf("ha: replication: %v", err)
			select { // a peer that fails is slowed, not served at the rate it fails
			case <-ctx.Done():
			case <-time.After(syncFailPause):
			}
		}
		_ = c.Close()
	}
}

func (s *SyncServer) fromPeer(c net.Conn) bool {
	a, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return false
	}
	ip, ok := netip.AddrFromSlice(a.IP)
	if !ok {
		return false
	}
	ip = ip.Unmap()
	want := s.Peer.Unmap()
	if want.Zone() != "" || a.Zone != "" {
		ip = ip.WithZone(a.Zone)
		return ip == want
	}
	return ip == want && !ip.IsLinkLocalUnicast() // a link-local peer is named with its interface
}

func (s *SyncServer) serveOne(ctx context.Context, c net.Conn, k []byte, to, hto time.Duration) error {
	_ = c.SetDeadline(time.Now().Add(min(to, handshakeTime))) // short: until the peer has proved the key it holds the only place
	ns := make([]byte, syncNonce)
	if _, err := rand.Read(ns); err != nil {
		return err
	}
	if _, err := c.Write(ns); err != nil {
		return err
	}
	proof := make([]byte, syncNonce+sha256.Size)
	if _, err := io.ReadFull(c, proof); err != nil {
		return fmt.Errorf("the handshake: %w", err)
	}
	nc, mac := proof[:syncNonce], proof[syncNonce:]
	if !hmac.Equal(mac, syncMAC(k, []byte("c"), ids(s.PeerID, s.Self), ns, nc)) {
		return errors.New("a peer that does not hold the key")
	}
	if _, err := c.Write(syncMAC(k, []byte("s"), ids(s.PeerID, s.Self), ns, nc)); err != nil {
		return err
	}
	_ = c.SetDeadline(time.Now().Add(to))
	ks := sessionKey(k, s.PeerID, s.Self, ns, nc)
	req, err := readFrame(c, ks, 0, MaxSyncFrame)
	if err != nil {
		return err
	}
	sealed := isSealed(req)
	if sealed {
		plain, err := openPayload(ks, 0, ids(s.PeerID, s.Self), req)
		if err != nil {
			return err // the frame was authentic but is not what a peer makes: nothing is answered, nothing is handled
		}
		req = append([]byte{SealedClass}, plain...)
	}
	if !s.busy.CompareAndSwap(false, true) {
		return writeFrame(c, ks, 1, append([]byte{answerRefused}, "busy: an earlier request is still running"...))
	}
	hctx, cancel := context.WithTimeout(ctx, hto)
	defer cancel()
	type result struct {
		out []byte
		err error
	}
	rc := make(chan result, 1)
	go func() {
		defer s.busy.Store(false)
		o, e := s.Handle(hctx, req)
		rc <- result{o, e}
	}()
	var out []byte
	var herr error
	select { // a handler that does not look at its context must not hold the service
	case r := <-rc:
		out, herr = r.out, r.err
	case <-hctx.Done():
		herr = errors.New("timed out: the outcome is not known")
	}
	if herr == nil && len(out) > MaxSyncFrame {
		herr = errors.New("the answer is too long")
	}
	_ = c.SetDeadline(time.Now().Add(to))
	if herr != nil {
		reason := herr.Error()
		if len(reason) > maxReason {
			reason = reason[:maxReason]
		}
		return writeFrame(c, ks, 1, append([]byte{answerRefused}, reason...))
	}
	if sealed {
		body, err := sealPayload(ks, 1, ids(s.PeerID, s.Self), out)
		if err != nil {
			return err
		}
		if len(body) > MaxSyncFrame {
			return writeFrame(c, ks, 1, append([]byte{answerRefused}, "the answer is too long"...))
		}
		return writeFrame(c, ks, 1, append([]byte{answerOK}, body...))
	}
	return writeFrame(c, ks, 1, append([]byte{answerOK}, out...))
}

// SyncClient sends one request to the peer and returns its answer.
type SyncClient struct {
	Key  []byte
	Peer netip.AddrPort
	// Self and PeerID are the node ids (1 and 2).
	Self, PeerID int
	// Local, when set, is the address the connection is made from (the node's own address on the link).
	Local   netip.Addr
	Timeout time.Duration // the whole call, handler included; 0 is 150 s, more than the server's longest
}

// Call makes the connection, checks that the server holds the key, and only then sends req.
func (c *SyncClient) Call(ctx context.Context, req []byte) ([]byte, error) {
	if err := checkKey(c.Key); err != nil {
		return nil, err
	}
	if err := checkIDs(c.Self, c.PeerID); err != nil {
		return nil, err
	}
	if len(req) > MaxSyncFrame {
		return nil, errors.New("ha: the request is over the limit")
	}
	if !c.Peer.IsValid() {
		return nil, errors.New("ha: no peer address")
	}
	to := c.Timeout
	if to <= 0 {
		to = defaultClientTime
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	d := net.Dialer{}
	if c.Local.IsValid() {
		d.LocalAddr = &net.TCPAddr{IP: c.Local.AsSlice(), Zone: c.Local.Zone()}
	}
	conn, err := d.DialContext(ctx, "tcp", c.Peer.String())
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	dl, _ := ctx.Deadline()
	_ = conn.SetDeadline(dl)
	go func() { // a cancelled context ends a read that is waiting
		<-ctx.Done()
		_ = conn.SetDeadline(time.Now())
	}()
	k := syncSubkey(c.Key)
	ns := make([]byte, syncNonce)
	if _, err := io.ReadFull(conn, ns); err != nil {
		return nil, fmt.Errorf("ha: the handshake: %w", err)
	}
	nc := make([]byte, syncNonce)
	if _, err := rand.Read(nc); err != nil {
		return nil, err
	}
	if _, err := conn.Write(append(append([]byte(nil), nc...), syncMAC(k, []byte("c"), ids(c.Self, c.PeerID), ns, nc)...)); err != nil {
		return nil, err
	}
	proof := make([]byte, sha256.Size)
	if _, err := io.ReadFull(conn, proof); err != nil {
		return nil, fmt.Errorf("ha: the handshake: %w", err)
	}
	if !hmac.Equal(proof, syncMAC(k, []byte("s"), ids(c.Self, c.PeerID), ns, nc)) {
		return nil, errors.New("ha: the peer did not prove that it holds the key")
	}
	ks := sessionKey(k, c.Self, c.PeerID, ns, nc)
	sealed := isSealed(req)
	wire := req
	if sealed {
		var err error
		if wire, err = sealPayload(ks, 0, ids(c.Self, c.PeerID), req[1:]); err != nil {
			return nil, err
		}
		if len(wire) > MaxSyncFrame {
			return nil, errors.New("ha: the request is over the limit")
		}
	}
	if err := writeFrame(conn, ks, 0, wire); err != nil {
		return nil, err
	}
	ans, err := readFrame(conn, ks, 1, MaxSyncFrame+1)
	if err != nil {
		return nil, err
	}
	if len(ans) == 0 {
		return nil, errors.New("ha: an empty answer")
	}
	switch ans[0] {
	case answerOK:
		if sealed { // an answer to a sealed request that is not sealed is a downgrade
			return openPayload(ks, 1, ids(c.Self, c.PeerID), ans[1:])
		}
		return ans[1:], nil
	case answerRefused:
		return nil, &SyncRefused{Reason: cleanReason(ans[1:])}
	}
	return nil, errors.New("ha: an answer of a kind that is not known")
}

// cleanReason keeps a refusal's text to printable ASCII and a short length: it is shown to people and goes into alarms.
func cleanReason(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if sb.Len() >= maxReason {
			break
		}
		if c >= 0x20 && c < 0x7f {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('?')
		}
	}
	return sb.String()
}
