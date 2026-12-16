// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrBusy is returned by Open when the relay holds as many sessions as it may.
var ErrBusy = errors.New("msrp: no room for another session")

// ErrPolicy is returned by Open for a leg the relay will not make.
var ErrPolicy = errors.New("msrp: leg refused")

// Config is the relay's limits and times. NewRelay fills in what is zero from DefaultConfig.
type Config struct {
	Limits Limits
	// MaxSessions is how many sessions (two legs each) are open at once. MaxUnbound is the connections that have not yet sent a frame.
	MaxSessions int
	MaxUnbound  int
	// MaxPending is the requests a session has forwarded and not had an answer to.
	MaxPending int
	// MaxMessage is the most bytes of one message (a message is sent as chunks), and MaxOpenMessages the most messages a session has under way.
	MaxMessage      int64
	MaxOpenMessages int
	// ContentTypes are the media types that cross (without parameters, lower case); anything else is answered 415.
	ContentTypes []string
	// FileTypes are the media types of files (RCS), which cross as well, each message of them up to MaxFile bytes. Their chunks are not counted among the
	// requests of the session: they have a room of their own, FileChunksPerSecond for each leg, and a sender that is faster is made to wait, not refused.
	FileTypes           []string
	MaxFile             int64
	FileChunksPerSecond float64
	// FileBytesPerSecond paces the bytes of files on each leg, FileBytesPerSecondAll those of all legs together; a second's worth may be sent at once.
	FileBytesPerSecond    int64
	FileBytesPerSecondAll int64
	// RequestsPerSecond and Burst limit the requests of one session (both directions together).
	RequestsPerSecond float64
	Burst             int
	// BindTimeout is the time a new connection has for its first frame, and a leg the relay waits for its peer to be connected.
	BindTimeout time.Duration
	// TransactionTimeout is how long a forwarded request waits for its answer before the sender gets 408.
	TransactionTimeout time.Duration
	IdleTimeout        time.Duration // a session that carries nothing for this long ends
	// FrameTimeout is the time a frame has to arrive complete once its first byte has: a peer cannot hold a connection with a frame that never ends.
	FrameTimeout time.Duration
	WriteTimeout time.Duration
	DialTimeout  time.Duration
	// MaxUnboundPerIP is the connections one address may hold that have not yet sent a frame.
	MaxUnboundPerIP int
	// OwnAddresses are the addresses of the SBC itself (the listen addresses): a leg is never connected to one of them, or to the address a session advertises.
	OwnAddresses []netip.Addr
	// MinPeerPort is the lowest port a leg the relay connects out on may go to; AllowLoopback lets it go to a loopback address (tests, a local peer).
	MinPeerPort   int
	AllowLoopback bool
	// Dial opens the connection of a leg the relay connects out on; the address is a literal IP and port that were checked against the leg's list.
	Dial func(addr string) (net.Conn, error)
	// TLS is the certificate the relay presents on secure legs; without it no secure leg can be opened and ServeTLS refuses to run.
	TLS *TLSConfig
}

// DefaultConfig is what a relay uses where the configuration says nothing. 911 text sessions are short messages; files (RCS) need a higher
// MaxMessage and more ContentTypes, set on purpose.
var DefaultConfig = Config{
	Limits:          DefaultLimits,
	MaxSessions:     2048,
	MaxUnbound:      256,
	MaxPending:      64,
	MaxMessage:      65536,
	MaxOpenMessages: 16,
	// message/cpim is not here: its inner headers hold addresses and a second content type that nothing here looks at yet.
	ContentTypes:          []string{"text/plain", "application/im-iscomposing+xml", "message/imdn+xml"},
	MaxUnboundPerIP:       8,
	MinPeerPort:           1024,
	RequestsPerSecond:     20,
	FileChunksPerSecond:   256,
	FileBytesPerSecond:    DefaultFileBytesPerSecond,
	FileBytesPerSecondAll: DefaultFileBytesPerSecondAll,
	Burst:                 40,
	BindTimeout:           5 * time.Second,
	TransactionTimeout:    30 * time.Second,
	IdleTimeout:           6 * time.Hour, // a quiet session is not an ended call (an emergency one is never released for silence): the signalling ends it with the call, this covers an end that was lost
	FrameTimeout:          30 * time.Second,
	WriteTimeout:          10 * time.Second,
	DialTimeout:           5 * time.Second,
}

// The default paces of files, in bytes a second: of one leg, and of the whole relay.
const (
	DefaultFileBytesPerSecond    = 1 << 20
	DefaultFileBytesPerSecondAll = 8 << 20
)

// byteBucket allows rate bytes a second and a second's worth at once. What is taken beyond that is owed: take says how long the taker waits.
type byteBucket struct {
	tokens float64
	at     time.Time
}

func (b *byteBucket) take(now time.Time, rate int64, n int) time.Duration {
	r := float64(rate)
	if b.at.IsZero() {
		b.tokens, b.at = r, now
	}
	if now.After(b.at) {
		b.tokens, b.at = min(r, b.tokens+now.Sub(b.at).Seconds()*r), now
	}
	if b.tokens -= float64(n); b.tokens >= 0 {
		return 0
	}
	return time.Duration(-b.tokens / r * float64(time.Second))
}

// takeWithin takes n bytes unless the wait for them would be longer than most, and then takes nothing.
func (b *byteBucket) takeWithin(now time.Time, rate int64, n int, most time.Duration) (time.Duration, bool) {
	wait := b.take(now, rate, n)
	if wait > most {
		b.tokens += float64(n)
		return 0, false
	}
	return wait, true
}

// maxSharedWait is how long a file chunk may wait for the relay's budget, which other sessions use up: next to nothing, since the leg's reader would wait with
// it, and so would the texts and answers behind it, chunk after chunk.
const maxSharedWait = 10 * time.Millisecond

// maxFailed is how many refused files a leg's later chunks are refused for.
const maxFailed = 16

// Stats are the counters of a relay.
type Stats struct {
	Sessions       int    `json:"sessions"`
	Opened         uint64 `json:"opened"`
	Forwarded      uint64 `json:"forwarded"`
	RefusedSource  uint64 `json:"refused_source"`  // a connection from an address outside the leg's list
	RefusedUnknown uint64 `json:"refused_unknown"` // a connection or a request for a session the relay does not hold
	RefusedPolicy  uint64 `json:"refused_policy"`  // content type, size, method or message that is not allowed
	RefusedRate    uint64 `json:"refused_rate"`
	TimedOut       uint64 `json:"timed_out"`
	DialFailed     uint64 `json:"dial_failed"`
	RefusedTLS     uint64 `json:"refused_tls"`  // a secure connection whose certificate did not verify for its leg
	RefusedFull    uint64 `json:"refused_full"` // a session not opened because the relay holds as many as it may
}

// LegSpec describes one side of a session.
type LegSpec struct {
	// Local is the host and port the relay advertises for this leg (the address the peer reaches it on); the session identifier is made by Open.
	Local URI
	// Accept is true when the peer connects to the relay, false when the relay connects to the first URI of Peer.
	Accept bool
	// Peer is the path the peer gave: the To-Path of what the relay sends it.
	Peer []URI
	// Allow lists the addresses the peer may connect from, and for a leg the relay connects out on, the addresses it may connect to.
	Allow []netip.Prefix
	// Roots are the certificate authorities a secure leg's peer must chain to (its certificate must also name the peer's address). Required when
	// Local is secure; every URI of the peer's path is then secure as well, and on a plain leg none is.
	Roots *x509.CertPool
	// Revoked, when set, says whether a certificate of a secure leg's verified chain has been revoked by its authority.
	Revoked func(chain []*x509.Certificate) bool
}

// Relay is the MSRP back-to-back relay: it holds the sessions and the listeners that accept the peers' connections.
type Relay struct {
	cfg Config
	// ctx ends when the relay is closed: it bounds the handshakes of the connections the relay makes
	ctx  context.Context
	stop context.CancelFunc

	mu       sync.Mutex
	sessions map[string]*Session // by the session identifier of either leg
	count    int
	unbound  int
	perIP    map[netip.Addr]int
	waiting  map[net.Conn]struct{} // accepted, no first frame yet
	lns      []net.Listener
	closed   bool

	fileMu    sync.Mutex
	fileBytes byteBucket // of all legs

	opened, forwarded, refSource, refUnknown, refPolicy, refRate, timedOut, dialFailed, refTLS, refFull atomic.Uint64
}

// NewRelay makes a relay.
func NewRelay(cfg Config) *Relay {
	d := DefaultConfig
	if cfg.Limits == (Limits{}) {
		cfg.Limits = d.Limits
	}
	if cfg.MaxSessions == 0 {
		cfg.MaxSessions = d.MaxSessions
	}
	if cfg.MaxUnbound == 0 {
		cfg.MaxUnbound = d.MaxUnbound
	}
	if cfg.MaxPending == 0 {
		cfg.MaxPending = d.MaxPending
	}
	if cfg.MaxMessage == 0 {
		cfg.MaxMessage = d.MaxMessage
	}
	if cfg.MaxOpenMessages == 0 {
		cfg.MaxOpenMessages = d.MaxOpenMessages
	}
	if cfg.ContentTypes == nil {
		cfg.ContentTypes = d.ContentTypes
	}
	if cfg.FileChunksPerSecond == 0 {
		cfg.FileChunksPerSecond = d.FileChunksPerSecond
	}
	if cfg.FileBytesPerSecond == 0 {
		cfg.FileBytesPerSecond = d.FileBytesPerSecond
	}
	if cfg.FileBytesPerSecondAll == 0 {
		cfg.FileBytesPerSecondAll = d.FileBytesPerSecondAll
	}
	if cfg.RequestsPerSecond == 0 {
		cfg.RequestsPerSecond = d.RequestsPerSecond
	}
	if cfg.Burst == 0 {
		cfg.Burst = d.Burst
	}
	if cfg.BindTimeout == 0 {
		cfg.BindTimeout = d.BindTimeout
	}
	if cfg.TransactionTimeout == 0 {
		cfg.TransactionTimeout = d.TransactionTimeout
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = d.IdleTimeout
	}
	if cfg.MaxUnboundPerIP == 0 {
		cfg.MaxUnboundPerIP = d.MaxUnboundPerIP
	}
	if cfg.MinPeerPort == 0 {
		cfg.MinPeerPort = d.MinPeerPort
	}
	if cfg.FrameTimeout == 0 {
		cfg.FrameTimeout = d.FrameTimeout
	}
	if cfg.WriteTimeout == 0 {
		cfg.WriteTimeout = d.WriteTimeout
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = d.DialTimeout
	}
	if cfg.Dial == nil {
		timeout := cfg.DialTimeout
		d := net.Dialer{Timeout: timeout}
		cfg.Dial = func(addr string) (net.Conn, error) { return d.DialContext(context.Background(), "tcp", addr) }
	}
	ctx, stop := context.WithCancel(context.Background())
	return &Relay{ctx: ctx, stop: stop, cfg: cfg, sessions: map[string]*Session{}, perIP: map[netip.Addr]int{}, waiting: map[net.Conn]struct{}{}}
}

// Stats returns the counters.
func (r *Relay) Stats() Stats {
	r.mu.Lock()
	n := r.count
	r.mu.Unlock()
	return Stats{Sessions: n, Opened: r.opened.Load(), Forwarded: r.forwarded.Load(), RefusedSource: r.refSource.Load(), RefusedUnknown: r.refUnknown.Load(),
		RefusedPolicy: r.refPolicy.Load(), RefusedRate: r.refRate.Load(), TimedOut: r.timedOut.Load(), DialFailed: r.dialFailed.Load(), RefusedTLS: r.refTLS.Load(), RefusedFull: r.refFull.Load()}
}

// Close ends every session and stops the listeners.
func (r *Relay) Close() {
	r.stop()
	r.mu.Lock()
	r.closed = true
	lns := r.lns
	r.lns = nil
	for c := range r.waiting {
		closeConn(c)
	}
	var all []*Session
	seen := map[*Session]bool{}
	for _, s := range r.sessions {
		if !seen[s] {
			seen[s] = true
			all = append(all, s)
		}
	}
	r.mu.Unlock()
	for _, ln := range lns {
		_ = ln.Close()
	}
	for _, s := range all {
		s.Close()
	}
}

// Serve accepts the peers' connections on ln until the listener or the relay is closed. A TLS listener makes MSRPS.
func (r *Relay) Serve(ln net.Listener) error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = ln.Close()
		return net.ErrClosed
	}
	r.lns = append(r.lns, ln)
	r.mu.Unlock()
	var pause time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			// out of descriptors or the like: wait and try again, as net/http does; only a closed listener ends the loop
			var ne net.Error
			if errors.As(err, &ne) && !errors.Is(err, net.ErrClosed) && (ne.Timeout() || isTemporary(ne)) {
				pause = min(max(2*pause, 5*time.Millisecond), time.Second)
				time.Sleep(pause)
				continue
			}
			return err
		}
		pause = 0
		ip := remoteIP(c)
		r.mu.Lock()
		over := r.unbound >= r.cfg.MaxUnbound || r.perIP[ip] >= r.cfg.MaxUnboundPerIP
		if !over {
			r.unbound++
			r.perIP[ip]++
			r.waiting[c] = struct{}{}
		}
		r.mu.Unlock()
		if over {
			r.refUnknown.Add(1)
			closeConn(c)
			continue
		}
		go r.accepted(c)
	}
}

func isTemporary(e net.Error) bool {
	t, ok := e.(interface{ Temporary() bool })
	return ok && t.Temporary()
}

func newID(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("msrp: no random bytes: " + err.Error())
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
}

func newTID() string {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		panic("msrp: no random bytes: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func remoteIP(c net.Conn) netip.Addr {
	if t, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		if a, ok := netip.AddrFromSlice(t.IP); ok {
			return a.Unmap()
		}
	}
	return netip.Addr{}
}

// unmapPrefix writes a prefix of v4-mapped form (::ffff:a.b.c.d/n) as the IPv4 prefix it means.
func unmapPrefix(x netip.Prefix) netip.Prefix {
	if a := x.Addr(); a.Is4In6() && x.Bits() >= 96 {
		return netip.PrefixFrom(a.Unmap(), x.Bits()-96)
	}
	return x
}

func within(p []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, x := range p {
		if unmapPrefix(x).Contains(a) {
			return true
		}
	}
	return false
}

type leg struct {
	idx     int
	local   URI
	accept  bool
	peer    []URI
	allow   []netip.Prefix
	roots   *x509.CertPool // the authorities of a secure leg's peer
	revoked func([]*x509.Certificate) bool
	conn    net.Conn
	gen     int // grows with every connection the leg takes, so a late close does not unbind a newer one
	wmu     sync.Mutex

	// what the peer on this leg is allowed to use: each side has its own budgets, so one cannot use up the other's
	tokens  float64
	refill  time.Time
	pendN   int
	silentN int
	fileN   int
	// the chunks of files the leg may send, refilled with time
	fileTokens float64
	fileRefill time.Time
	fileBytes  byteBucket
	// the delivery reports the leg may send: theirs, so that they use nothing of what it may say
	reportTokens float64
	reportRefill time.Time
	// sentFile: a chunk of a file has gone to this leg, so reports of one come from it
	sentFile bool
	// failed are the files of this leg that were refused a chunk: a ring, the oldest forgotten
	failed     [maxFailed]string
	nextFailed int
	msgs       map[string]*message
}

type pend struct {
	via      int    // the leg the request went out on
	origin   int    // the leg it came in on, -1 for the relay's own bind
	origTID  string // the sender's transaction id
	origFrom string // the sender's From-Path, the To-Path of the answer
	silent   bool   // Failure-Report: partial, no answer is an answer (not counted in pendN)
	file     bool
	ogen     int // the connection of the origin leg the request came in on
	timer    *time.Timer
}

type message struct {
	high int64  // the highest byte the message has had
	kind string // its media type, the same for every chunk
	seen time.Time
}

// Session is two legs and the frames between them.
type Session struct {
	r    *Relay
	legs [2]*leg

	mu      sync.Mutex
	closed  bool
	changed chan struct{} // closed and replaced when a leg gets a connection
	pending map[string]*pend
	active  time.Time
	done    chan struct{}
}

// Local is the URI the relay advertises for a leg (0 or 1), session identifier included.
func (s *Session) Local(i int) URI { return s.legs[i].local }

// peerAddressOK is the check of an address the relay would connect to: on the leg's list, and not an address that means this host or a whole network.
func (r *Relay) peerAddressOK(sp LegSpec) bool {
	a, err := netip.ParseAddr(sp.Peer[0].Host)
	if err != nil || a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	if a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsInterfaceLocalMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	if a.IsLoopback() && !r.cfg.AllowLoopback {
		return false
	}
	for _, o := range r.cfg.OwnAddresses {
		if o.Unmap() == a {
			return false
		}
	}
	if l, err := netip.ParseAddr(sp.Local.Host); err == nil && l.Unmap() == a {
		return false
	}
	return within(sp.Allow, a) && sp.Peer[0].Port >= r.cfg.MinPeerPort
}

// secureOK checks what a leg's security needs: a secure leg has the relay's certificate to present and an authority for the peer, and the scheme of every URI
// of the peer's path is the leg's (a path never turns a secure leg plain or the other way round).
func (r *Relay) secureOK(sp LegSpec, peer []URI) error {
	if sp.Local.Secure && (r.cfg.TLS == nil || sp.Roots == nil) {
		return errors.New("a secure leg needs the relay's certificate and an authority for its peer")
	}
	for _, p := range peer {
		if p.Secure != sp.Local.Secure {
			return errors.New("the peer's path and the leg do not agree on being secure")
		}
	}
	return nil
}

// Open makes a session. The legs the peers connect to are served by Serve; a leg the relay connects out on is connected at once.
func (r *Relay) Open(a, b LegSpec) (*Session, error) {
	specs := [2]LegSpec{a, b}
	for i, sp := range specs {
		if sp.Local.Host == "" || sp.Local.Port < 1 || sp.Local.Port > 65535 {
			return nil, fmt.Errorf("%w: leg %d has no local address", ErrPolicy, i)
		}
		if len(sp.Allow) == 0 || len(sp.Peer) > MaxPath {
			return nil, fmt.Errorf("%w: leg %d needs an address list and a peer path of at most %d URIs", ErrPolicy, i, MaxPath)
		}
		if err := r.secureOK(sp, sp.Peer); err != nil {
			return nil, fmt.Errorf("%w: leg %d: %w", ErrPolicy, i, err)
		}
		if !sp.Accept && len(sp.Peer) > 0 && !r.peerAddressOK(sp) {
			return nil, fmt.Errorf("%w: leg %d would connect to an address or port that is not allowed", ErrPolicy, i)
		}
	}
	r.mu.Lock()
	if r.closed || r.count >= r.cfg.MaxSessions {
		if !r.closed {
			r.refFull.Add(1)
		}
		r.mu.Unlock()
		return nil, ErrBusy
	}
	s := &Session{r: r, changed: make(chan struct{}), pending: map[string]*pend{}, active: time.Now(), done: make(chan struct{})}
	for i, sp := range specs {
		var id string
		for {
			id = newID(16)
			if _, dup := r.sessions[id]; !dup {
				break
			}
		}
		l := &leg{idx: i, accept: sp.Accept, peer: append([]URI(nil), sp.Peer...), allow: append([]netip.Prefix(nil), sp.Allow...), roots: sp.Roots, revoked: sp.Revoked,
			tokens: float64(r.cfg.Burst), refill: time.Now(), fileTokens: 1, fileRefill: time.Now(), reportTokens: float64(r.cfg.Burst), reportRefill: time.Now(), msgs: map[string]*message{}}
		l.local = sp.Local
		l.local.Session = id
		s.legs[i] = l
		r.sessions[id] = s
	}
	r.count++
	r.mu.Unlock()
	r.opened.Add(1)
	go s.watch()
	for i, sp := range specs {
		if !sp.Accept && len(sp.Peer) > 0 {
			go s.dial(s.legs[i], append([]URI(nil), sp.Peer...))
		}
	}
	return s, nil
}

// SetPeer gives a leg the path its peer sent (the a=path of the SDP), when that was not known at Open. It can be done once. A leg the relay connects
// out on is connected now, after the same checks as at Open.
func (s *Session) SetPeer(i int, peer []URI) error {
	if i < 0 || i > 1 || len(peer) == 0 || len(peer) > MaxPath {
		return fmt.Errorf("%w: no such leg or a peer path of a wrong length", ErrPolicy)
	}
	l := s.legs[i]
	peer = append([]URI(nil), peer...) // what is checked is what is used, whatever the caller does with its slice
	if err := s.r.secureOK(LegSpec{Local: l.local, Roots: l.roots}, peer); err != nil {
		return fmt.Errorf("%w: %w", ErrPolicy, err)
	}
	if !l.accept && !s.r.peerAddressOK(LegSpec{Local: l.local, Peer: peer, Allow: l.allow}) {
		return fmt.Errorf("%w: the leg would connect to an address or port that is not allowed", ErrPolicy)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrNoSession
	}
	if len(l.peer) > 0 {
		s.mu.Unlock()
		return ErrPeerSet
	}
	l.peer = peer
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
	if !l.accept {
		go s.dial(l, peer)
	}
	return nil
}

// Close ends the session and its connections.
func (s *Session) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	close(s.done)
	for _, p := range s.pending {
		if p.timer != nil {
			p.timer.Stop()
		}
	}
	s.pending = nil
	var conns []net.Conn
	for _, l := range s.legs {
		if l.conn != nil {
			conns = append(conns, l.conn)
			l.conn = nil
		}
	}
	s.mu.Unlock()
	r := s.r
	r.mu.Lock()
	for _, l := range s.legs {
		delete(r.sessions, l.local.Session)
	}
	r.count--
	r.mu.Unlock()
	for _, c := range conns {
		closeConn(c)
	}
}

func (s *Session) touch() {
	s.mu.Lock()
	s.active = time.Now()
	s.mu.Unlock()
}

// watch ends the session that has carried nothing for the idle time.
func (s *Session) watch() {
	idle := s.r.cfg.IdleTimeout
	t := time.NewTicker(max(idle/4, time.Millisecond))
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			s.mu.Lock()
			quiet := time.Since(s.active)
			s.mu.Unlock()
			if quiet >= idle {
				s.Close()
				return
			}
		}
	}
}

// bind gives the leg its connection, or refuses when it has one already.
func (s *Session) bind(l *leg, c net.Conn) (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || l.conn != nil {
		return 0, false
	}
	l.conn = c
	l.gen++
	close(s.changed)
	s.changed = make(chan struct{})
	return l.gen, true
}

func (s *Session) unbind(l *leg, gen int) {
	var c net.Conn
	s.mu.Lock()
	if l.gen == gen && l.conn != nil {
		c = l.conn
		l.conn = nil
	}
	s.mu.Unlock()
	if c != nil {
		closeConn(c)
	}
}

// accepted handles a connection from a peer: its first frame says which leg of which session it is for.
func (r *Relay) accepted(c net.Conn) {
	ip := remoteIP(c)
	released := false
	release := func() { // the connection no longer counts as one that has not said what it is for
		if !released {
			released = true
			r.mu.Lock()
			delete(r.waiting, c)
			r.unbound--
			if r.perIP[ip]--; r.perIP[ip] <= 0 {
				delete(r.perIP, ip)
			}
			r.mu.Unlock()
		}
	}
	bound := false
	defer func() {
		if !bound {
			closeConn(c)
		}
		release()
	}()
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(r.cfg.BindTimeout))
	f, err := ReadFrame(br, r.cfg.Limits)
	if err != nil || !f.IsRequest() {
		return
	}
	path, err := ParsePath(f.Get("To-Path"))
	if err != nil || len(path) != 1 {
		r.refUnknown.Add(1)
		return
	}
	r.mu.Lock()
	s := r.sessions[path[0].Session]
	r.mu.Unlock()
	if s == nil {
		r.refUnknown.Add(1)
		reply(c, f, 481, "session does not exist", r.cfg.WriteTimeout)
		return
	}
	var l *leg
	for _, x := range s.legs {
		if x.local.Session == path[0].Session {
			l = x
		}
	}
	if l == nil || !l.accept || !ip.IsValid() {
		r.refUnknown.Add(1)
		return
	}
	if !within(l.allow, ip) {
		r.refSource.Add(1)
		return
	}
	// a leg is reached the way it was offered: a connection that is secure only where the leg is, and its certificate vouched for by the leg's authority
	tc, isTLS := c.(*tls.Conn)
	if isTLS != l.local.Secure {
		r.refUnknown.Add(1)
		return
	}
	if isTLS && verifyPeer(l.roots, l.revoked, tc.ConnectionState(), ip) != nil {
		r.refTLS.Add(1)
		return
	}
	gen, ok := s.bind(l, c)
	if !ok {
		r.refUnknown.Add(1)
		reply(c, f, 481, "the leg has a connection", r.cfg.WriteTimeout)
		return
	}
	bound = true
	release()
	s.serve(l, gen, c, br, f)
}

// reply answers a request on a connection that is not (or not yet) a leg's, with no paths of a session.
func reply(c net.Conn, req *Frame, status int, comment string, d time.Duration) {
	a := &Frame{TID: req.TID, Status: status, Comment: comment, Flag: '$'}
	_ = c.SetWriteDeadline(time.Now().Add(d))
	_, _ = a.WriteTo(c)
}

// dial connects a leg the relay connects out on and binds the connection with an empty SEND, as the active end of a session does.
func (s *Session) dial(l *leg, peer []URI) {
	addr := net.JoinHostPort(peer[0].Host, strconv.Itoa(peer[0].Port))
	c, err := s.r.cfg.Dial(addr)
	if err == nil && l.local.Secure {
		var sc net.Conn
		if sc, err = s.r.secureDial(c, l, peer[0].Host); err != nil {
			closeConn(c)
		} else {
			c = sc
		}
	}
	if err != nil {
		s.r.dialFailed.Add(1)
		s.Close()
		return
	}
	gen, ok := s.bind(l, c)
	if !ok {
		closeConn(c)
		return
	}
	tid := newTID()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.pending[tid] = &pend{via: l.idx, origin: -1, timer: time.AfterFunc(s.r.cfg.TransactionTimeout, func() { s.expire(tid) })}
	s.mu.Unlock()
	f := &Frame{TID: tid, Method: "SEND", Flag: '$'}
	f.Set("To-Path", FormatPath(peer))
	f.Set("From-Path", l.local.String())
	f.Set("Message-ID", newTID())
	if err := s.write(l, f); err != nil {
		s.Close()
		return
	}
	s.serve(l, gen, c, bufio.NewReader(c), nil)
}

// serve reads the leg's connection until it ends. first is a frame already read.
func (s *Session) serve(l *leg, gen int, c net.Conn, br *bufio.Reader, first *Frame) {
	defer s.unbind(l, gen)
	f := first
	for {
		if f == nil {
			// quiet between frames is the session's idle time; once a frame has begun, it has FrameTimeout to end
			_ = c.SetReadDeadline(time.Time{})
			if _, err := br.Peek(1); err != nil {
				if !l.accept {
					s.Close() // nobody can connect to a leg the relay dialled: its end is the session's
				}
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(s.r.cfg.FrameTimeout))
			var err error
			f, err = ReadFrame(br, s.r.cfg.Limits)
			if err != nil {
				// a connection that drops leaves a leg the peer connects to free for it to connect again; a frame that is wrong, too big or too
				// slow ends the session, and so does the end of a leg the relay dialled
				if !l.accept || errors.Is(err, ErrMalformed) || errors.Is(err, ErrTooLarge) || errors.Is(err, os.ErrDeadlineExceeded) {
					s.Close()
				}
				return
			}
		}
		s.touch()
		if !s.handle(l, f) {
			s.Close()
			return
		}
		f = nil
	}
}

// write sends a frame on the leg. A write that fails leaves the stream cut, so the connection ends.
func (s *Session) write(l *leg, f *Frame) error {
	s.mu.Lock()
	c := l.conn
	s.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	l.wmu.Lock()
	_ = c.SetWriteDeadline(time.Now().Add(s.r.cfg.WriteTimeout))
	_, err := f.WriteTo(c)
	l.wmu.Unlock()
	if err != nil && !errors.Is(err, ErrMalformed) {
		s.mu.Lock()
		if l.conn == c {
			l.conn = nil
		}
		s.mu.Unlock()
		closeConn(c)
	}
	return err
}

// phrase is the text the relay writes after a status: the same for every call, never a peer's.
func phrase(status int) string {
	switch status {
	case 200:
		return "OK"
	case 400:
		return "Bad request"
	case 403:
		return "Forbidden"
	case 408:
		return "Request timeout"
	case 413:
		return "Message too large"
	case 415:
		return "Unsupported media type"
	case 423:
		return "Out of bounds"
	case 481:
		return "No session"
	case 501:
		return "Not implemented"
	case 506:
		return "Wrong session"
	}
	return "Response"
}

// answer is the relay's own answer to a request that came in on leg l.
func (s *Session) answer(l *leg, req *Frame, status int) bool {
	a := &Frame{TID: req.TID, Status: status, Comment: phrase(status), Flag: '$'}
	if from, err := ParsePath(req.Get("From-Path")); err == nil {
		a.Set("To-Path", FormatPath(from))
	}
	a.Set("From-Path", l.local.String())
	return s.write(l, a) == nil
}

// policy is what may cross of a Content-Type: its media type, the most bytes of one message of it, whether it is a file, and whether it crosses at all.
func (s *Session) policy(ct string) (mt string, limit int64, file, ok bool) {
	mt, _, _ = strings.Cut(ct, ";")
	mt = strings.ToLower(strings.TrimSpace(mt))
	switch cfg := &s.r.cfg; {
	case slices.Contains(cfg.ContentTypes, mt):
		return mt, cfg.MaxMessage, false, true
	case slices.Contains(cfg.FileTypes, mt):
		return mt, cfg.MaxFile, true, true
	}
	return mt, 0, false, false
}

// pace waits until the leg may send a file chunk of n bytes at its own pace: the reader of the leg stops, and so does its peer. It refuses the chunk when the
// files of all sessions leave no room for it. ended: the session ended while it waited.
func (s *Session) pace(l *leg, n int) (refused, ended bool) {
	if !s.paceChunk(l) {
		return false, true
	}
	s.r.fileMu.Lock()
	shared, ok := s.r.fileBytes.takeWithin(time.Now(), s.r.cfg.FileBytesPerSecondAll, n, maxSharedWait)
	s.r.fileMu.Unlock()
	if !ok {
		return true, false
	}
	s.mu.Lock()
	wait := max(shared, l.fileBytes.take(time.Now(), s.r.cfg.FileBytesPerSecond, n))
	s.mu.Unlock()
	if wait == 0 {
		return false, false
	}
	select {
	case <-time.After(wait):
		return false, false
	case <-s.done:
		return false, true
	}
}

// paceChunk takes one of the leg's file chunks, waiting for it when there is none.
func (s *Session) paceChunk(l *leg) bool {
	for {
		s.mu.Lock()
		now := time.Now()
		rate := s.r.cfg.FileChunksPerSecond
		l.fileTokens = min(rate, l.fileTokens+now.Sub(l.fileRefill).Seconds()*rate)
		l.fileRefill = now
		if l.fileTokens >= 1 {
			l.fileTokens--
			s.active = now
			s.mu.Unlock()
			return true
		}
		wait := time.Duration((1 - l.fileTokens) / rate * float64(time.Second))
		s.mu.Unlock()
		select {
		case <-time.After(wait):
		case <-s.done:
			return false
		}
	}
}

// reportAllowance is what a leg may report a second and at once: as much as it may say, and where it has been sent a file, as much as the chunks of one.
func (r *Relay) reportAllowance(l *leg) (rate, burst float64) {
	rate, burst = r.cfg.RequestsPerSecond, float64(r.cfg.Burst)
	if l.sentFile {
		rate, burst = max(rate, r.cfg.FileChunksPerSecond), max(burst, r.cfg.FileChunksPerSecond)
	}
	return rate, burst
}

// fileSentTo notes that a file goes to a leg, which may now report it at the pace of its chunks.
func (s *Session) fileSentTo(l *leg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !l.sentFile {
		l.sentFile = true
		l.reportTokens, l.reportRefill = max(l.reportTokens, s.r.cfg.FileChunksPerSecond), time.Now()
	}
}

// takeReport uses one of the leg's reports.
func (s *Session) takeReport(l *leg) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	rate, burst := s.r.reportAllowance(l)
	l.reportTokens = min(burst, l.reportTokens+now.Sub(l.reportRefill).Seconds()*rate)
	l.reportRefill = now
	if l.reportTokens < 1 {
		return false
	}
	l.reportTokens--
	s.active = now
	return true
}

// take uses one token of the leg's request budget.
func (s *Session) take(l *leg) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	l.tokens = min(float64(s.r.cfg.Burst), l.tokens+now.Sub(l.refill).Seconds()*s.r.cfg.RequestsPerSecond)
	l.refill = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

func digits(s string) (int64, bool) {
	if s == "" || len(s) > 15 {
		return 0, false
	}
	var n int64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int64(s[i]-'0')
	}
	return n, true
}

// byteRange reads "start-end/total" (end and total may be *). Its parts are plain digits.
type rng struct {
	start, end, total int64 // -1 for *
}

func parseRange(v string) (rng, bool) {
	r := rng{end: -1, total: -1}
	span, tot, ok := strings.Cut(v, "/")
	if !ok {
		return r, false
	}
	st, en, ok := strings.Cut(span, "-")
	if !ok {
		return r, false
	}
	var good bool
	if r.start, good = digits(st); !good || r.start < 1 {
		return r, false
	}
	if en != "*" {
		if r.end, good = digits(en); !good {
			return r, false
		}
	}
	if tot != "*" {
		if r.total, good = digits(tot); !good {
			return r, false
		}
	}
	return r, true
}

func (r rng) String() string {
	f := func(n int64) string {
		if n < 0 {
			return "*"
		}
		return strconv.FormatInt(n, 10)
	}
	return strconv.FormatInt(r.start, 10) + "-" + f(r.end) + "/" + f(r.total)
}

// singles are the headers that may be there once only: a second value is one the other side could take instead of the one that was checked.
var singles = []string{"To-Path", "From-Path", "Message-ID", "Byte-Range", "Content-Type", "Success-Report", "Failure-Report", "Status", "Content-Disposition"}

// handle takes one frame that came in on leg l; it returns false when the session must end.
func (s *Session) handle(l *leg, f *Frame) bool {
	other := s.legs[1-l.idx]
	if !f.IsRequest() {
		return s.response(l, f)
	}
	fr := strings.ToLower(f.Get("Failure-Report"))
	report := f.Method == "REPORT" // a REPORT is never answered, not even to refuse it; a SEND that asked for no failure report is not either
	drop := func() bool { s.r.refPolicy.Add(1); return true }
	answer := func(status int) bool {
		if report || fr == "no" {
			return true
		}
		return s.answer(l, f, status)
	}
	// refuse is for what no counter has noted yet: unanswered, it is counted here. What was counted already is only answered.
	refuse := func(status int) bool {
		if report || fr == "no" {
			s.r.refPolicy.Add(1)
		}
		return answer(status)
	}
	to, err := ParsePath(f.Get("To-Path"))
	if err != nil || len(to) != 1 || to[0].Session != l.local.Session {
		s.r.refUnknown.Add(1)
		return answer(481)
	}
	if _, err := ParsePath(f.Get("From-Path")); err != nil {
		return refuse(400)
	}
	for _, n := range singles {
		if len(f.Values(n)) > 1 {
			return refuse(400)
		}
	}
	switch f.Method {
	case "SEND", "REPORT":
	default:
		s.r.refPolicy.Add(1)
		return answer(501)
	}
	if f.Method == "SEND" && len(f.Body) == 0 && f.Get("Content-Type") == "" {
		if !s.take(l) {
			s.r.refRate.Add(1)
			return true
		}
		if fr == "no" || fr == "partial" {
			return true
		}
		return s.answer(l, f, 200) // the binding or keep-alive SEND (often with a range of 1-0/0): it is the relay's to answer
	}
	id := f.Get("Message-ID")
	if id == "" || len(id) > 64 {
		return refuse(400)
	}
	var kind string
	var limit int64
	var file bool
	allowed := false
	if f.Method == "SEND" {
		kind, limit, file, allowed = s.policy(f.Get("Content-Type"))
	}
	switch {
	case f.Method == "REPORT":
		if !s.takeReport(l) {
			s.r.refRate.Add(1)
			return true
		}
	case file && s.hasFailed(l, f.Get("Message-ID")):
		s.r.refPolicy.Add(1)
		return answer(413)
	case file:
		refused, ended := s.pace(l, len(f.Body))
		if ended {
			return false
		}
		if refused {
			s.r.refRate.Add(1)
			s.fail(l, f.Get("Message-ID"), f.Flag)
			return answer(403)
		}
	case !s.take(l):
		s.r.refRate.Add(1)
		return answer(403)
	}
	out := &Frame{TID: newTID(), Method: f.Method, Flag: f.Flag}
	out.Set("From-Path", other.local.String())
	out.Set("Message-ID", id)
	silent := false
	undo := func() {}
	switch f.Method {
	case "REPORT":
		out.Flag = '$'
		if len(f.Body) != 0 || f.Get("Content-Type") != "" {
			return drop()
		}
		st, ok := reportStatus(f.Get("Status"))
		if !ok {
			return drop()
		}
		out.Set("Status", st)
		if br := f.Get("Byte-Range"); br != "" {
			r, ok := parseRange(br)
			if !ok || (r.end >= 0 && (r.end < r.start-1 || (r.total >= 0 && r.end > r.total))) {
				return drop()
			}
			out.Set("Byte-Range", r.String())
		}
	case "SEND":
		if !allowed {
			s.r.refPolicy.Add(1)
			return answer(415)
		}
		out.Body = f.Body
		out.Set("Content-Type", f.Get("Content-Type"))
		for _, h := range []string{"Success-Report", "Failure-Report"} {
			v := strings.ToLower(f.Get(h))
			if v == "" {
				continue
			}
			if v != "yes" && v != "no" && (h != "Failure-Report" || v != "partial") {
				return refuse(400)
			}
			out.Set(h, v)
		}
		silent = fr == "partial"
		if cd := f.Get("Content-Disposition"); cd != "" {
			out.Set("Content-Disposition", cd)
		}
		n := int64(len(f.Body))
		var high int64
		if br := f.Get("Byte-Range"); br == "" {
			if f.Flag == '+' || s.inProgress(l, id) {
				return refuse(400) // chunks of a message say where they go
			}
			high = n
		} else {
			r, ok := parseRange(br)
			if !ok {
				return refuse(400)
			}
			end := r.start - 1
			if n > 0 {
				end = r.start + n - 1
			}
			if r.end >= 0 && r.end != end {
				return refuse(400)
			}
			r.end = end
			if r.total >= 0 && r.end > r.total {
				return refuse(400)
			}
			high = end
			if r.total > limit || high > limit {
				s.r.refPolicy.Add(1)
				return answer(413)
			}
			out.Set("Byte-Range", r.String())
		}
		status, u := s.account(l, id, kind, high, limit, f.Flag)
		if status != 0 {
			s.r.refPolicy.Add(1)
			return answer(status)
		}
		undo = u
	}
	// the other side must be connected: a peer that connects late is waited for, for a moment
	deadline := time.NewTimer(s.r.cfg.BindTimeout)
	defer deadline.Stop()
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return false
		}
		oc := other.conn
		ready := oc != nil && len(other.peer) > 0
		if ready {
			out.Set("To-Path", FormatPath(other.peer))
		}
		ch := s.changed
		s.mu.Unlock()
		if ready {
			break
		}
		select {
		case <-ch:
		case <-deadline.C:
			undo()
			return refuse(481)
		case <-s.done:
			return false
		}
	}
	entered := false
	if f.Method == "SEND" && fr != "no" {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return false
		}
		if (!silent && !file && l.pendN >= s.r.cfg.MaxPending) || (!silent && file && l.fileN >= 4*s.r.cfg.MaxPending) || (silent && l.silentN >= 8*s.r.cfg.MaxPending) {
			s.mu.Unlock()
			undo()
			s.r.refRate.Add(1)
			return answer(403)
		}
		tid := out.TID
		switch {
		case silent:
			l.silentN++
		case file:
			l.fileN++
		default:
			l.pendN++
		}
		s.pending[tid] = &pend{via: other.idx, origin: l.idx, origTID: f.TID, origFrom: f.Get("From-Path"), silent: silent, file: file, ogen: l.gen,
			timer: time.AfterFunc(s.r.cfg.TransactionTimeout, func() { s.expire(tid) })}
		s.mu.Unlock()
		entered = true
	}
	if file {
		s.fileSentTo(other)
	}
	if err := s.write(other, out); err != nil {
		if errors.Is(err, ErrMalformed) {
			if entered {
				s.forget(out.TID)
			}
			undo()
			return drop()
		}
		if other.accept {
			// the peer of an accepted leg can connect again: this message did not cross, the sender is told, the session stays
			if entered {
				s.forget(out.TID)
			}
			undo()
			return refuse(481)
		}
		return false
	}
	s.r.forwarded.Add(1)
	return true
}

// forget removes a request that was entered and not sent.
func (s *Session) forget(tid string) {
	s.mu.Lock()
	p := s.pending[tid]
	if p != nil {
		delete(s.pending, tid)
		if p.timer != nil {
			p.timer.Stop()
		}
		s.release(p)
	}
	s.mu.Unlock()
}

// release gives back the room a request took (s.mu is held).
func (s *Session) release(p *pend) {
	if p.origin < 0 {
		return
	}
	switch {
	case p.silent:
		s.legs[p.origin].silentN--
	case p.file:
		s.legs[p.origin].fileN--
	default:
		s.legs[p.origin].pendN--
	}
}

// fail notes that a file of the leg was refused a chunk and is over, and gives back the room of its message.
func (s *Session) fail(l *leg, id string, flag byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(l.msgs, id)
	if flag == '+' {
		l.failed[l.nextFailed], l.nextFailed = id, (l.nextFailed+1)%maxFailed
	}
}

// hasFailed tells whether the file with this identifier is over.
func (s *Session) hasFailed(l *leg, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return id != "" && slices.Contains(l.failed[:], id)
}

// inProgress tells whether the leg has a message under way with this identifier.
func (s *Session) inProgress(l *leg, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := l.msgs[id]
	return ok
}

// reportStatus checks the Status of a REPORT ("000 200 text") and writes it with the relay's own text.
func reportStatus(v string) (string, bool) {
	parts := strings.SplitN(v, " ", 3)
	if len(parts) < 2 || len(parts[0]) != 3 || len(parts[1]) != 3 {
		return "", false
	}
	if _, ok := digits(parts[0]); !ok {
		return "", false
	}
	code, ok := digits(parts[1])
	if !ok || code < 100 {
		return "", false
	}
	return parts[0] + " " + parts[1] + " " + phrase(int(code)), true
}

// account notes the highest byte the message has had and says with which status the relay refuses another chunk of it (0: it takes it); undo puts the message back as it was, for a
// chunk that is refused after all. A message that is neither ended nor added to for a while is forgotten, so that a peer cannot hold the room for messages
// by never ending them.
func (s *Session) account(l *leg, id, kind string, high, limit int64, flag byte) (int, func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, m := range l.msgs {
		if now.Sub(m.seen) > 2*s.r.cfg.TransactionTimeout {
			delete(l.msgs, k)
		}
	}
	var before *message
	if m := l.msgs[id]; m != nil {
		c := *m
		before = &c
	}
	undo := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if before == nil {
			delete(l.msgs, id)
		} else {
			l.msgs[id] = before
		}
	}
	m := l.msgs[id]
	if m == nil {
		if len(l.msgs) >= s.r.cfg.MaxOpenMessages {
			return 413, nil
		}
		m = &message{kind: kind}
		l.msgs[id] = m
	}
	if m.kind != kind {
		return 415, nil // the limit is of the type the message began with
	}
	m.seen = now
	m.high = max(m.high, high)
	if m.high > limit {
		delete(l.msgs, id)
		return 413, nil
	}
	if flag != '+' {
		delete(l.msgs, id)
	}
	return 0, undo
}

// response takes an answer from leg l to a request the relay sent there.
func (s *Session) response(l *leg, f *Frame) bool {
	s.mu.Lock()
	p := s.pending[f.TID]
	if p == nil || p.via != l.idx {
		s.mu.Unlock()
		s.r.refUnknown.Add(1)
		return true
	}
	delete(s.pending, f.TID)
	if p.timer != nil {
		p.timer.Stop()
	}
	s.release(p)
	if p.origin < 0 {
		s.mu.Unlock()
		return f.Status == 200 // the answer to the relay's own binding SEND
	}
	back := s.legs[p.origin]
	stale := back.gen != p.ogen // the sender's connection ended and the leg was taken again
	s.mu.Unlock()
	if stale {
		return true
	}
	a := &Frame{TID: p.origTID, Status: f.Status, Comment: phrase(f.Status), Flag: '$'}
	a.Set("To-Path", p.origFrom)
	a.Set("From-Path", back.local.String())
	_ = s.write(back, a)
	return true
}

// expire answers 408 to the sender of a request the other side never answered, unless the sender asked to hear of failures only.
func (s *Session) expire(tid string) {
	s.mu.Lock()
	p := s.pending[tid]
	if p == nil {
		s.mu.Unlock()
		return
	}
	delete(s.pending, tid)
	s.release(p)
	stale := p.origin >= 0 && s.legs[p.origin].gen != p.ogen
	s.mu.Unlock()
	if p.silent || stale {
		return
	}
	s.r.timedOut.Add(1)
	if p.origin < 0 {
		s.Close()
		return
	}
	back := s.legs[p.origin]
	a := &Frame{TID: p.origTID, Status: 408, Comment: phrase(408), Flag: '$'}
	a.Set("To-Path", p.origFrom)
	a.Set("From-Path", back.local.String())
	_ = s.write(back, a)
}
