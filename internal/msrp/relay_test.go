// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const wait = 2 * time.Second

func lo() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")} }

// testConfig is a configuration with short times and room enough.
func testConfig() Config {
	c := DefaultConfig
	c.BindTimeout = 300 * time.Millisecond
	c.TransactionTimeout = 400 * time.Millisecond
	c.IdleTimeout = 5 * time.Second
	c.WriteTimeout = time.Second
	c.AllowLoopback = true
	c.MinPeerPort = 1
	return c
}

type rig struct {
	t      *testing.T
	relay  *Relay
	addr   string // the relay's listener
	listen net.Listener
}

func newRig(t *testing.T, cfg Config) *rig {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := NewRelay(cfg)
	go func() { _ = r.Serve(ln) }()
	t.Cleanup(func() { r.Close() })
	return &rig{t: t, relay: r, addr: ln.Addr().String(), listen: ln}
}

func (g *rig) local() URI {
	ap := netip.MustParseAddrPort(g.addr)
	// the host the relay advertises is another loopback address than the one it listens on: a leg is never dialled to the advertised address
	return URI{Host: "127.0.0.9", Port: int(ap.Port())}
}

// endpoint is a test peer: it connects to the relay and speaks MSRP.
type endpoint struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
	me   URI // the URI it says it is
	to   URI // the relay's URI for its leg
	n    int
}

func (g *rig) dial(me, to URI) *endpoint {
	g.t.Helper()
	c, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", g.addr)
	if err != nil {
		g.t.Fatal(err)
	}
	g.t.Cleanup(func() { _ = c.Close() })
	return &endpoint{t: g.t, conn: c, r: bufio.NewReader(c), me: me, to: to}
}

func (e *endpoint) tid() string { e.n++; return fmt.Sprintf("t%s%d", e.me.Session, e.n) }

func (e *endpoint) write(f *Frame) {
	e.t.Helper()
	_ = e.conn.SetWriteDeadline(time.Now().Add(wait))
	if _, err := f.WriteTo(e.conn); err != nil {
		e.t.Fatal(err)
	}
}

func (e *endpoint) read() *Frame {
	e.t.Helper()
	_ = e.conn.SetReadDeadline(time.Now().Add(wait))
	f, err := ReadFrame(e.r, DefaultLimits)
	if err != nil {
		e.t.Fatalf("read: %v", err)
	}
	return f
}

// readErr reads until the connection ends or a frame arrives; it returns the error ("" for a frame).
func (e *endpoint) readErr(d time.Duration) (*Frame, error) {
	_ = e.conn.SetReadDeadline(time.Now().Add(d))
	return ReadFrame(e.r, DefaultLimits)
}

func (e *endpoint) request(method string, hdr ...string) *Frame {
	f := &Frame{TID: e.tid(), Method: method, Flag: '$'}
	f.Set("To-Path", e.to.String())
	f.Set("From-Path", e.me.String())
	for i := 0; i+1 < len(hdr); i += 2 {
		f.Set(hdr[i], hdr[i+1])
	}
	return f
}

func (e *endpoint) text(msgID, body string) *Frame {
	f := e.request("SEND", "Message-ID", msgID, "Byte-Range", fmt.Sprintf("1-%d/%d", len(body), len(body)), "Content-Type", "text/plain")
	f.Body = []byte(body)
	return f
}

// bind sends the empty SEND that makes the connection, and checks the 200.
func (e *endpoint) bind() {
	e.t.Helper()
	e.write(e.request("SEND", "Message-ID", "bind"+e.me.Session))
	if r := e.read(); r.Status != 200 {
		e.t.Fatalf("bind answered %d %s", r.Status, r.Comment)
	}
}

// pair opens a session between a caller and a trunk that both connect to the relay, and binds them.
func (g *rig) pair() (caller, trunk *endpoint, s *Session) {
	g.t.Helper()
	callerURI := URI{Host: "127.0.0.1", Port: 40001, Session: "callersess"}
	trunkURI := URI{Host: "127.0.0.1", Port: 40002, Session: "trunksess"}
	var err error
	s, err = g.relay.Open(
		LegSpec{Local: g.local(), Accept: true, Peer: []URI{callerURI}, Allow: lo()},
		LegSpec{Local: g.local(), Accept: true, Peer: []URI{trunkURI}, Allow: lo()},
	)
	if err != nil {
		g.t.Fatal(err)
	}
	caller = g.dial(callerURI, s.Local(0))
	trunk = g.dial(trunkURI, s.Local(1))
	caller.bind()
	trunk.bind()
	return caller, trunk, s
}

func TestATextMessageCrossesWithItsPathsRewritten(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, s := g.pair()

	m := caller.text("m1", "help")
	caller.write(m)
	got := trunk.read()
	if got.Method != "SEND" || string(got.Body) != "help" || got.Get("Message-ID") != "m1" || got.Get("Byte-Range") != "1-4/4" || got.Get("Content-Type") != "text/plain" {
		t.Fatalf("what the trunk saw: %+v", got)
	}
	if got.Get("To-Path") != trunk.me.String() {
		t.Fatalf("To-Path %q, want the trunk's own %q", got.Get("To-Path"), trunk.me.String())
	}
	if got.Get("From-Path") != s.Local(1).String() {
		t.Fatalf("From-Path %q, want the relay's %q", got.Get("From-Path"), s.Local(1).String())
	}
	if strings.Contains(got.Get("From-Path"), "40001") || strings.Contains(got.Get("From-Path"), "callersess") {
		t.Fatalf("the caller's own path crossed: %q", got.Get("From-Path"))
	}

	// the trunk answers; the caller sees the answer to its own transaction, from the relay
	ans := &Frame{TID: got.TID, Status: 200, Comment: "OK", Flag: '$'}
	ans.Set("To-Path", got.Get("From-Path"))
	ans.Set("From-Path", got.Get("To-Path"))
	trunk.write(ans)
	r := caller.read()
	if r.Status != 200 || r.TID != m.TID {
		t.Fatalf("answer %+v for transaction %s", r, m.TID)
	}
	if r.Get("To-Path") != caller.me.String() || r.Get("From-Path") != s.Local(0).String() {
		t.Fatalf("answer paths %q %q", r.Get("To-Path"), r.Get("From-Path"))
	}
}

func TestAReportCrossesTheOtherWay(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, s := g.pair()
	rep := trunk.request("REPORT", "Message-ID", "m1", "Byte-Range", "1-4/4", "Status", "000 200 OK")
	trunk.write(rep)
	got := caller.read()
	if got.Method != "REPORT" || got.Get("Status") != "000 200 OK" || got.Get("Message-ID") != "m1" {
		t.Fatalf("%+v", got)
	}
	if got.Get("To-Path") != caller.me.String() || got.Get("From-Path") != s.Local(0).String() {
		t.Fatalf("paths %q %q", got.Get("To-Path"), got.Get("From-Path"))
	}
}

func TestTheBindingSendIsAnsweredByTheRelayAndNotPassedOn(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, _ := g.pair()
	if f, err := trunk.readErr(150 * time.Millisecond); err == nil {
		t.Fatalf("the trunk got %+v for the caller's binding SEND", f)
	}
	_ = caller
}

func TestHeadersOutsideTheListAreNotPassedOn(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, _ := g.pair()
	m := caller.text("m2", "x")
	m.Set("X-Real-Address", "10.9.8.7")
	m.Set("Use-Path", "msrp://10.9.8.7:1/zz;tcp")
	m.Set("Expires", "3600")
	caller.write(m)
	got := trunk.read()
	for _, h := range got.Headers {
		switch strings.ToLower(h.Name) {
		case "to-path", "from-path", "message-id", "byte-range", "content-type":
		default:
			t.Fatalf("header %s: %s crossed", h.Name, h.Value)
		}
	}
}

func TestAContentTypeOutsideThePolicyIsRefused(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, _ := g.pair()
	for _, ct := range []string{"application/x-msdownload", "message/cpim"} {
		m := caller.text("m3", "x")
		m.Set("Content-Type", ct)
		caller.write(m)
		if r := caller.read(); r.Status != 415 || r.TID != m.TID {
			t.Fatalf("%s: got %+v", ct, r)
		}
	}
	if f, err := trunk.readErr(150 * time.Millisecond); err == nil {
		t.Fatalf("crossed: %+v", f)
	}
}

func TestEveryDefaultContentTypeCrosses(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, _ := g.pair()
	for _, ct := range []string{"text/plain", "text/plain;charset=utf-8", "application/im-iscomposing+xml", "message/imdn+xml"} {
		m := caller.text("m"+ct[:3], "x")
		m.Set("Content-Type", ct)
		caller.write(m)
		if got := trunk.read(); got.Get("Content-Type") != ct {
			t.Fatalf("%s: %+v", ct, got)
		}
		trunk.write(&Frame{TID: trunk.lastTID(), Status: 200, Comment: "OK", Flag: '$'})
		caller.read()
	}
}

func (e *endpoint) lastTID() string { return fmt.Sprintf("t%s%d", e.me.Session, e.n) }

func TestAMessageOverTheLimitIsRefused(t *testing.T) {
	cfg := testConfig()
	cfg.MaxMessage = 100
	g := newRig(t, cfg)
	caller, trunk, _ := g.pair()
	m := caller.text("big", "x")
	m.Set("Byte-Range", "1-1/101")
	caller.write(m)
	if r := caller.read(); r.Status != 413 {
		t.Fatalf("got %+v", r)
	}
	// a message whose chunks add up to more than the limit
	sum := 0
	for i := 0; i < 4; i++ {
		c := caller.text("chunks", strings.Repeat("a", 40))
		c.Set("Byte-Range", fmt.Sprintf("%d-%d/*", sum+1, sum+40))
		c.Flag = '+'
		sum += 40
		caller.write(c)
		if i < 2 {
			got := trunk.read()
			trunk.write(&Frame{TID: got.TID, Status: 200, Flag: '$'})
			caller.read()
			continue
		}
		if r := caller.read(); r.Status != 413 {
			t.Fatalf("chunk %d: %+v", i, r)
		}
		break
	}
}

func TestAnUnknownMethodIsNotImplemented(t *testing.T) {
	g := newRig(t, testConfig())
	caller, _, _ := g.pair()
	caller.write(caller.request("AUTH", "Message-ID", "a"))
	if r := caller.read(); r.Status != 501 {
		t.Fatalf("got %+v", r)
	}
}

func TestARequestThatNeverGetsAnAnswerEndsWith408(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, _ := g.pair()
	m := caller.text("m4", "x")
	caller.write(m)
	trunk.read() // and the trunk says nothing
	if r := caller.read(); r.Status != 408 || r.TID != m.TID {
		t.Fatalf("got %+v", r)
	}
}

func TestAnAnswerNoRequestWaitsForIsDropped(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, s := g.pair()
	ans := &Frame{TID: "nosuchtid", Status: 200, Flag: '$'}
	ans.Set("To-Path", s.Local(1).String())
	ans.Set("From-Path", trunk.me.String())
	trunk.write(ans)
	if f, err := caller.readErr(150 * time.Millisecond); err == nil {
		t.Fatalf("crossed: %+v", f)
	}
}

func TestTooManyOpenRequestsAreRefused(t *testing.T) {
	cfg := testConfig()
	cfg.MaxPending = 3
	cfg.TransactionTimeout = 5 * time.Second
	g := newRig(t, cfg)
	caller, trunk, _ := g.pair()
	for i := 0; i < 3; i++ {
		caller.write(caller.text(fmt.Sprintf("p%d", i), "x"))
		trunk.read()
	}
	m := caller.text("p4", "x")
	caller.write(m)
	if r := caller.read(); r.Status != 403 || r.TID != m.TID {
		t.Fatalf("got %+v", r)
	}
}

func TestARequestWithTheWrongToPathIsRefused(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, s := g.pair()
	// the trunk's session on the caller's connection
	m := caller.text("m5", "x")
	m.Set("To-Path", s.Local(1).String())
	caller.write(m)
	if r := caller.read(); r.Status != 481 {
		t.Fatalf("got %+v", r)
	}
	if f, err := trunk.readErr(150 * time.Millisecond); err == nil {
		t.Fatalf("crossed: %+v", f)
	}
	// more than one URI in To-Path
	m = caller.text("m6", "x")
	m.Set("To-Path", s.Local(0).String()+" msrp://10.1.1.1:5/zz;tcp")
	caller.write(m)
	if r := caller.read(); r.Status != 481 && r.Status != 400 {
		t.Fatalf("got %+v", r)
	}
}

func TestAConnectionOfAnUnknownSessionIsClosed(t *testing.T) {
	g := newRig(t, testConfig())
	e := g.dial(URI{Host: "127.0.0.1", Port: 1, Session: "x"}, URI{Host: "127.0.0.1", Port: 2, Session: "nosuchsession"})
	e.write(e.request("SEND", "Message-ID", "b"))
	f, err := e.readErr(wait)
	if err == nil && f.Status != 481 {
		t.Fatalf("got %+v", f)
	}
	if _, err := e.readErr(wait); err == nil {
		t.Fatal("the connection stays open")
	}
}

func TestAConnectionFromAnAddressOutsideTheListIsClosed(t *testing.T) {
	g := newRig(t, testConfig())
	callerURI := URI{Host: "127.0.0.1", Port: 40001, Session: "callersess"}
	s, err := g.relay.Open(
		LegSpec{Local: g.local(), Accept: true, Peer: []URI{callerURI}, Allow: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}},
		LegSpec{Local: g.local(), Accept: true, Peer: []URI{{Host: "127.0.0.1", Port: 2, Session: "t"}}, Allow: lo()},
	)
	if err != nil {
		t.Fatal(err)
	}
	e := g.dial(callerURI, s.Local(0))
	e.write(e.request("SEND", "Message-ID", "b"))
	if f, err := e.readErr(wait); err == nil {
		t.Fatalf("answered: %+v", f)
	}
	if st := g.relay.Stats(); st.RefusedSource == 0 {
		t.Fatalf("not counted: %+v", st)
	}
}

func TestAConnectionThatSendsNothingIsClosed(t *testing.T) {
	g := newRig(t, testConfig())
	e := g.dial(URI{Host: "127.0.0.1", Port: 1, Session: "x"}, URI{Host: "127.0.0.1", Port: 2, Session: "y"})
	if _, err := e.readErr(wait); err == nil {
		t.Fatal("a silent connection is kept")
	}
}

func TestOnlyOneConnectionHoldsALeg(t *testing.T) {
	g := newRig(t, testConfig())
	caller, _, s := g.pair()
	second := g.dial(caller.me, s.Local(0))
	second.write(second.request("SEND", "Message-ID", "b2"))
	if f, err := second.readErr(wait); err == nil && f.Status == 200 {
		t.Fatalf("a second connection took the leg: %+v", f)
	}
	// the first still works
	caller.write(caller.text("m7", "x"))
}

func TestALegCanBeTakenAgainAfterItsConnectionEnds(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, s := g.pair()
	_ = caller.conn.Close()
	time.Sleep(50 * time.Millisecond)
	again := g.dial(caller.me, s.Local(0))
	again.bind()
	again.write(again.text("m8", "back"))
	if got := trunk.read(); string(got.Body) != "back" {
		t.Fatalf("%+v", got)
	}
}

func TestTheNumberOfSessionsIsLimited(t *testing.T) {
	cfg := testConfig()
	cfg.MaxSessions = 2
	g := newRig(t, cfg)
	spec := LegSpec{Local: g.local(), Accept: true, Peer: []URI{{Host: "127.0.0.1", Port: 1, Session: "p"}}, Allow: lo()}
	for i := 0; i < 2; i++ {
		if _, err := g.relay.Open(spec, spec); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := g.relay.Open(spec, spec); err == nil {
		t.Fatal("a third session is opened")
	}
}

func TestASessionThatIsClosedFreesItsPlaceAndEndsItsConnections(t *testing.T) {
	cfg := testConfig()
	cfg.MaxSessions = 1
	g := newRig(t, cfg)
	caller, trunk, s := g.pair()
	s.Close()
	if _, err := caller.readErr(wait); err == nil {
		t.Fatal("the caller's connection stays open")
	}
	if _, err := trunk.readErr(wait); err == nil {
		t.Fatal("the trunk's connection stays open")
	}
	spec := LegSpec{Local: g.local(), Accept: true, Peer: []URI{{Host: "127.0.0.1", Port: 1, Session: "p"}}, Allow: lo()}
	if _, err := g.relay.Open(spec, spec); err != nil {
		t.Fatalf("the place was not freed: %v", err)
	}
}

func TestAnIdleSessionEnds(t *testing.T) {
	cfg := testConfig()
	cfg.IdleTimeout = 200 * time.Millisecond
	g := newRig(t, cfg)
	caller, _, _ := g.pair()
	if _, err := caller.readErr(wait); err == nil {
		t.Fatal("an idle session is kept")
	}
	if st := g.relay.Stats(); st.Sessions != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestTheRateOfMessagesIsLimited(t *testing.T) {
	cfg := testConfig()
	cfg.RequestsPerSecond = 5
	cfg.Burst = 5
	cfg.TransactionTimeout = 5 * time.Second
	g := newRig(t, cfg)
	caller, trunk, _ := g.pair()
	refused := 0
	for i := 0; i < 30; i++ {
		caller.write(caller.text(fmt.Sprintf("r%d", i), "x"))
	}
	for {
		f, err := caller.readErr(300 * time.Millisecond)
		if err != nil {
			break
		}
		if f.Status == 403 {
			refused++
		}
	}
	_ = trunk
	if refused < 20 {
		t.Fatalf("only %d of 30 refused", refused)
	}
}

// A leg the relay connects out on: the peer is where the path says, after the check against the list.
func TestALegIsConnectedToThePeerWhenThePeerAsksForIt(t *testing.T) {
	g := newRig(t, testConfig())
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	ap := netip.MustParseAddrPort(ln.Addr().String())
	peerURI := URI{Host: ap.Addr().String(), Port: int(ap.Port()), Session: "remote"}
	got := make(chan *Frame, 4)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		r := bufio.NewReader(c)
		for {
			f, err := ReadFrame(r, DefaultLimits)
			if err != nil {
				return
			}
			got <- f
			if f.IsRequest() {
				a := &Frame{TID: f.TID, Status: 200, Comment: "OK", Flag: '$'}
				a.Set("To-Path", f.Get("From-Path"))
				a.Set("From-Path", f.Get("To-Path"))
				_, _ = a.WriteTo(c)
			}
		}
	}()
	var dialed atomic.Int32
	g.relay.cfg.Dial = func(addr string) (net.Conn, error) {
		dialed.Add(1)
		return (&net.Dialer{Timeout: time.Second}).DialContext(context.Background(), "tcp", addr)
	}
	callerURI := URI{Host: "127.0.0.1", Port: 40001, Session: "callersess"}
	s, err := g.relay.Open(
		LegSpec{Local: g.local(), Accept: true, Peer: []URI{callerURI}, Allow: lo()},
		LegSpec{Local: g.local(), Accept: false, Peer: []URI{peerURI}, Allow: lo()},
	)
	if err != nil {
		t.Fatal(err)
	}
	// the relay opens the connection and binds it with an empty SEND
	select {
	case f := <-got:
		if f.Method != "SEND" || len(f.Body) != 0 || f.Get("To-Path") != peerURI.String() || f.Get("From-Path") != s.Local(1).String() {
			t.Fatalf("bind: %+v", f)
		}
	case <-time.After(wait):
		t.Fatal("the relay did not connect")
	}
	caller := g.dial(callerURI, s.Local(0))
	caller.bind()
	caller.write(caller.text("m9", "hi"))
	select {
	case f := <-got:
		if string(f.Body) != "hi" {
			t.Fatalf("%+v", f)
		}
	case <-time.After(wait):
		t.Fatal("the message did not cross")
	}
	if r := caller.read(); r.Status != 200 {
		t.Fatalf("%+v", r)
	}
}

func TestALegIsNeverConnectedOutsideTheList(t *testing.T) {
	g := newRig(t, testConfig())
	var dialed atomic.Int32
	g.relay.cfg.Dial = func(addr string) (net.Conn, error) {
		dialed.Add(1)
		return nil, fmt.Errorf("must not be called")
	}
	spec := LegSpec{Local: g.local(), Accept: true, Peer: []URI{{Host: "127.0.0.1", Port: 1, Session: "p"}}, Allow: lo()}
	for _, host := range []string{"203.0.113.9", "10.0.0.1", "169.254.169.254", "example.com", "::1"} {
		out := LegSpec{Local: g.local(), Accept: false, Peer: []URI{{Host: host, Port: 2855, Session: "p"}}, Allow: lo()}
		if _, err := g.relay.Open(spec, out); err == nil {
			t.Fatalf("a leg to %s opened", host)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if dialed.Load() != 0 {
		t.Fatal("the relay dialed")
	}
}

func TestSessionIdentifiersAreUnguessable(t *testing.T) {
	g := newRig(t, testConfig())
	spec := LegSpec{Local: g.local(), Accept: true, Peer: []URI{{Host: "127.0.0.1", Port: 1, Session: "p"}}, Allow: lo()}
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		s, err := g.relay.Open(spec, spec)
		if err != nil {
			t.Fatal(err)
		}
		for leg := 0; leg < 2; leg++ {
			id := s.Local(leg).Session
			if len(id) < 20 || seen[id] {
				t.Fatalf("identifier %q (length %d) or repeated", id, len(id))
			}
			seen[id] = true
		}
		s.Close()
	}
}

// A frame that stops half way is not waited for without end: a peer could hold a connection and a buffer with one byte a minute.
func TestAFrameThatStallsEndsTheSession(t *testing.T) {
	cfg := testConfig()
	cfg.FrameTimeout = 200 * time.Millisecond
	cfg.IdleTimeout = time.Minute
	g := newRig(t, cfg)
	caller, _, _ := g.pair()
	if _, err := caller.conn.Write([]byte("MSRP abc SEND\r\nMessage-ID: m\r\nContent-Type: text/plain\r\n\r\nhal")); err != nil {
		t.Fatal(err)
	}
	if _, err := caller.readErr(wait); err == nil {
		t.Fatal("a stalled frame is waited for")
	}
	if st := g.relay.Stats(); st.Sessions != 0 {
		t.Fatalf("%+v", st)
	}
}

// Quiet between frames is not a stall: a text session is quiet for minutes.
func TestQuietBetweenFramesIsNotAStall(t *testing.T) {
	cfg := testConfig()
	cfg.FrameTimeout = 100 * time.Millisecond
	cfg.IdleTimeout = time.Minute
	g := newRig(t, cfg)
	caller, trunk, _ := g.pair()
	time.Sleep(400 * time.Millisecond)
	caller.write(caller.text("m", "still here"))
	if got := trunk.read(); string(got.Body) != "still here" {
		t.Fatalf("%+v", got)
	}
}

func TestAMalformedFrameEndsTheSession(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, _ := g.pair()
	if _, err := caller.conn.Write([]byte("GARBAGE\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := caller.readErr(wait); err == nil {
		t.Fatal("the caller's connection stays open")
	}
	if _, err := trunk.readErr(wait); err == nil {
		t.Fatal("the trunk's connection stays open")
	}
}

func TestADroppedConnectionDoesNotEndTheSession(t *testing.T) {
	g := newRig(t, testConfig())
	caller, _, _ := g.pair()
	_ = caller.conn.Close()
	time.Sleep(100 * time.Millisecond)
	if st := g.relay.Stats(); st.Sessions != 1 {
		t.Fatalf("%+v", st)
	}
}

// ---- findings of the security review ----

func TestBoundLegsDoNotUseUpTheRoomForNewConnections(t *testing.T) {
	cfg := testConfig()
	cfg.MaxUnbound = 2
	g := newRig(t, cfg)
	for i := 0; i < 3; i++ {
		g.pair()
	}
}

func TestOneAddressCannotFillTheRoomForNewConnections(t *testing.T) {
	cfg := testConfig()
	cfg.MaxUnboundPerIP = 3
	cfg.BindTimeout = 2 * time.Second
	g := newRig(t, cfg)
	var held []net.Conn
	for i := 0; i < 3; i++ {
		c, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", g.addr)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	time.Sleep(100 * time.Millisecond)
	extra, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", g.addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = extra.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("the fourth silent connection of one address is kept: %v", err)
	}
	for _, c := range held {
		_ = c.Close()
	}
}

func TestARepeatedSingleValuedHeaderIsRefused(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, _ := g.pair()
	for _, name := range []string{"Content-Type", "Message-ID", "Byte-Range"} {
		m := caller.text("rep"+name, "x")
		m.Headers = append(m.Headers, Header{Name: name, Value: m.Get(name)})
		if name == "Content-Type" {
			m.Headers[len(m.Headers)-1].Value = "application/x-evil"
		}
		caller.write(m)
		if r := caller.read(); r.Status != 400 {
			t.Fatalf("%s repeated: %+v", name, r)
		}
	}
	if f, err := trunk.readErr(150 * time.Millisecond); err == nil {
		t.Fatalf("crossed: %+v", f)
	}
}

func TestAReportCarriesNoBody(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, _ := g.pair()
	rep := trunk.request("REPORT", "Message-ID", "m1", "Byte-Range", "1-4/4", "Status", "000 200 OK", "Content-Type", "application/x-evil")
	rep.Body = []byte("0123456789")
	trunk.write(rep)
	if f, err := caller.readErr(200 * time.Millisecond); err == nil {
		t.Fatalf("crossed: %+v", f)
	}
}

func TestFailureReportNoMakesNoPendingEntryAndNo408(t *testing.T) {
	cfg := testConfig()
	cfg.MaxPending = 2
	g := newRig(t, cfg)
	caller, trunk, _ := g.pair()
	for i := 0; i < 5; i++ {
		m := caller.text(fmt.Sprintf("n%d", i), "x")
		m.Set("Failure-Report", "no")
		caller.write(m)
		trunk.read()
	}
	if f, err := caller.readErr(600 * time.Millisecond); err == nil {
		t.Fatalf("the caller got %+v", f)
	}
}

func TestFailureReportPartialExpiresWithoutA408(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, _ := g.pair()
	m := caller.text("p", "x")
	m.Set("Failure-Report", "partial")
	caller.write(m)
	trunk.read()
	if f, err := caller.readErr(700 * time.Millisecond); err == nil {
		t.Fatalf("the caller got %+v", f)
	}
}

func TestThePendingLimitIsPerDirection(t *testing.T) {
	cfg := testConfig()
	cfg.MaxPending = 3
	cfg.TransactionTimeout = 5 * time.Second
	cfg.RequestsPerSecond = 1000
	cfg.Burst = 1000
	g := newRig(t, cfg)
	caller, trunk, _ := g.pair()
	for i := 0; i < 4; i++ {
		trunk.write(trunk.text(fmt.Sprintf("t%d", i), "x"))
	}
	for i := 0; i < 3; i++ {
		caller.read()
	}
	if r := trunk.read(); r.Status != 403 {
		t.Fatalf("the fourth open request of the trunk: %+v", r)
	}
	caller.write(caller.text("c", "help"))
	if got := trunk.read(); string(got.Body) != "help" {
		t.Fatalf("the trunk filled the caller's room: %+v", got)
	}
}

func TestACommentFromOneSideDoesNotCrossToTheOther(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, _ := g.pair()
	m := caller.text("c1", "x")
	caller.write(m)
	got := trunk.read()
	ans := &Frame{TID: got.TID, Status: 200, Comment: "OK from 10.9.8.7:2855 trunk-sbc.example", Flag: '$'}
	ans.Set("To-Path", got.Get("From-Path"))
	ans.Set("From-Path", got.Get("To-Path"))
	trunk.write(ans)
	r := caller.read()
	if r.Comment != "OK" {
		t.Fatalf("comment %q", r.Comment)
	}
	rep := trunk.request("REPORT", "Message-ID", "c1", "Byte-Range", "1-1/1", "Status", "000 200 from 10.9.8.7 secret")
	trunk.write(rep)
	fr := caller.read()
	if strings.Contains(fr.Get("Status"), "10.9.8.7") || !strings.HasPrefix(fr.Get("Status"), "000 200") {
		t.Fatalf("Status %q", fr.Get("Status"))
	}
}

func TestOneSideCannotUseUpTheOtherSidesBudgets(t *testing.T) {
	cfg := testConfig()
	cfg.RequestsPerSecond = 1
	cfg.Burst = 5
	cfg.MaxOpenMessages = 3
	cfg.TransactionTimeout = 5 * time.Second
	g := newRig(t, cfg)
	caller, trunk, _ := g.pair()
	for i := 0; i < 30; i++ {
		rep := trunk.request("REPORT", "Message-ID", "m", "Byte-Range", "1-1/1", "Status", "000 200 OK")
		trunk.write(rep)
	}
	for i := 0; i < 3; i++ { // the trunk opens messages it never ends
		m := trunk.text(fmt.Sprintf("open%d", i), "x")
		m.Set("Byte-Range", "1-1/*")
		m.Flag = '+'
		trunk.write(m)
	}
	time.Sleep(200 * time.Millisecond)
	for {
		if _, err := caller.readErr(150 * time.Millisecond); err != nil {
			break
		}
	}
	for { // what the relay answered to the trunk
		if _, err := trunk.readErr(150 * time.Millisecond); err != nil {
			break
		}
	}
	caller.write(caller.text("help", "help"))
	if got := trunk.read(); string(got.Body) != "help" {
		t.Fatalf("%+v", got)
	}
}

func TestAMessageThatIsNeverEndedIsForgotten(t *testing.T) {
	cfg := testConfig()
	cfg.MaxOpenMessages = 1
	cfg.TransactionTimeout = 200 * time.Millisecond
	g := newRig(t, cfg)
	caller, trunk, _ := g.pair()
	m := caller.text("a", "x")
	m.Set("Byte-Range", "1-1/*")
	m.Flag = '+'
	caller.write(m)
	trunk.write(&Frame{TID: trunk.read().TID, Status: 200, Flag: '$'})
	caller.read()
	time.Sleep(700 * time.Millisecond)
	caller.write(caller.text("b", "y"))
	if got := trunk.read(); string(got.Body) != "y" {
		t.Fatalf("%+v", got)
	}
}

func TestAByteRangeThatDoesNotFitItsBodyIsRefused(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, _ := g.pair()
	for _, br := range []string{"9000000000000-*/*", "1-9/2", "+1-2/2", "1-2/-0", "2-2/2", "1-3/3", "0-1/2", "1-1/70000"} {
		m := caller.text("br", "ab")
		m.Set("Byte-Range", br)
		caller.write(m)
		if r := caller.read(); r.Status != 400 && r.Status != 413 {
			t.Fatalf("%s: %+v", br, r)
		}
	}
	if f, err := trunk.readErr(150 * time.Millisecond); err == nil {
		t.Fatalf("crossed: %+v", f)
	}
	ok := caller.text("ok", "ab")
	ok.Set("Byte-Range", "1-*/*")
	caller.write(ok)
	if got := trunk.read(); got.Get("Byte-Range") != "1-2/*" {
		t.Fatalf("forwarded as %q", got.Get("Byte-Range"))
	}
}

func TestASendWithoutAByteRangeIsTheWholeMessage(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, _ := g.pair()
	m := caller.text("w", "whole")
	m.Headers = removeHeader(m.Headers, "Byte-Range")
	caller.write(m)
	if got := trunk.read(); string(got.Body) != "whole" {
		t.Fatalf("%+v", got)
	}
}

func removeHeader(h []Header, name string) []Header {
	var out []Header
	for _, x := range h {
		if !strings.EqualFold(x.Name, name) {
			out = append(out, x)
		}
	}
	return out
}

func TestALegIsNeverMadeToASpecialAddressOrPort(t *testing.T) {
	g := newRig(t, testConfig())
	g.relay.cfg.AllowLoopback = false
	g.relay.cfg.MinPeerPort = 1024
	g.relay.cfg.Dial = func(string) (net.Conn, error) { return nil, fmt.Errorf("must not be called") }
	spec := LegSpec{Local: g.local(), Accept: true, Peer: []URI{{Host: "127.0.0.1", Port: 40000, Session: "p"}}, Allow: lo()}
	all := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	for _, c := range []struct {
		host string
		port int
	}{{"0.0.0.0", 5000}, {"127.0.0.1", 5000}, {"169.254.169.254", 5000}, {"224.0.0.1", 5000}, {"255.255.255.255", 5000}, {"::", 5000}, {"::1", 5000},
		{"::ffff:127.0.0.1", 5000}, {"fe80::1", 5000}, {"203.0.113.9", 22}, {"203.0.113.9", 80}} {
		out := LegSpec{Local: g.local(), Accept: false, Peer: []URI{{Host: c.host, Port: c.port, Session: "p"}}, Allow: all}
		if _, err := g.relay.Open(spec, out); err == nil {
			t.Fatalf("a leg to %s:%d opened", c.host, c.port)
		}
	}
	out := LegSpec{Local: g.local(), Accept: false, Peer: []URI{{Host: "203.0.113.9", Port: 2855, Session: "p"}}, Allow: all}
	if _, err := g.relay.Open(spec, out); err != nil {
		t.Fatalf("an ordinary peer is refused: %v", err)
	}
}

func TestASessionEndsWhenItsDialledLegDrops(t *testing.T) {
	g := newRig(t, testConfig())
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	ap := netip.MustParseAddrPort(ln.Addr().String())
	go func() {
		c, err := ln.Accept()
		if err == nil {
			time.Sleep(100 * time.Millisecond)
			_ = c.Close()
		}
	}()
	spec := LegSpec{Local: g.local(), Accept: true, Peer: []URI{{Host: "127.0.0.1", Port: 40000, Session: "p"}}, Allow: lo()}
	out := LegSpec{Local: g.local(), Accept: false, Peer: []URI{{Host: ap.Addr().String(), Port: int(ap.Port()), Session: "r"}}, Allow: lo()}
	if _, err := g.relay.Open(spec, out); err != nil {
		t.Fatal(err)
	}
	time.Sleep(600 * time.Millisecond)
	if st := g.relay.Stats(); st.Sessions != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestAHeaderNameThatLooksLikeAnEndLineIsNotWritten(t *testing.T) {
	f := &Frame{TID: "t", Method: "SEND", Flag: '$'}
	f.Set("-------t", "x")
	var out bytes.Buffer
	if _, err := f.WriteTo(&out); err == nil {
		t.Fatalf("written: %q", out.String())
	}
}

func TestAPrefixInV4MappedFormMatches(t *testing.T) {
	if !within([]netip.Prefix{netip.MustParsePrefix("::ffff:192.0.2.0/120")}, netip.MustParseAddr("192.0.2.5")) {
		t.Fatal("no match")
	}
}

// ---- second round of the review ----

type failingConn struct{ net.Conn }

func (failingConn) Write([]byte) (int, error)        { return 0, fmt.Errorf("broken") }
func (failingConn) Read([]byte) (int, error)         { select {} }
func (failingConn) Close() error                     { return nil }
func (failingConn) SetWriteDeadline(time.Time) error { return nil }

func TestAFailedWriteToAnAcceptedLegKeepsTheSession(t *testing.T) {
	g := newRig(t, testConfig())
	callerURI := URI{Host: "127.0.0.1", Port: 40001, Session: "callersess"}
	trunkURI := URI{Host: "127.0.0.1", Port: 40002, Session: "trunksess"}
	s, err := g.relay.Open(LegSpec{Local: g.local(), Accept: true, Peer: []URI{callerURI}, Allow: lo()},
		LegSpec{Local: g.local(), Accept: true, Peer: []URI{trunkURI}, Allow: lo()})
	if err != nil {
		t.Fatal(err)
	}
	s.bind(s.legs[1], failingConn{})
	caller := g.dial(callerURI, s.Local(0))
	caller.bind()
	m := caller.text("m", "x")
	caller.write(m)
	if r := caller.read(); r.Status != 481 || r.TID != m.TID {
		t.Fatalf("got %+v", r)
	}
	if st := g.relay.Stats(); st.Sessions != 1 {
		t.Fatalf("%+v", st)
	}
	s.mu.Lock()
	n, p := s.legs[0].pendN, len(s.pending)
	s.mu.Unlock()
	if n != 0 || p != 0 {
		t.Fatalf("an entry is left: %d %d", n, p)
	}
}

func TestABindingSendWithAnEmptyRangeIsAnswered(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, _ := g.pair()
	m := caller.request("SEND", "Message-ID", "ka", "Byte-Range", "1-0/0")
	caller.write(m)
	if r := caller.read(); r.Status != 200 {
		t.Fatalf("got %+v", r)
	}
	if f, err := trunk.readErr(150 * time.Millisecond); err == nil {
		t.Fatalf("crossed: %+v", f)
	}
}

func TestARangeThatContradictsItselfIsRefused(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, _ := g.pair()
	for _, br := range []string{"1-*/1", "100-*/5", "6-*/5"} {
		m := caller.text("br", "0123456789")
		m.Set("Byte-Range", br)
		caller.write(m)
		if r := caller.read(); r.Status != 400 {
			t.Fatalf("%s: %+v", br, r)
		}
	}
	for _, br := range []string{"1-50/50", "5-2/10"} {
		m := caller.request("SEND", "Message-ID", "e", "Content-Type", "text/plain", "Byte-Range", br)
		caller.write(m)
		if r := caller.read(); r.Status != 400 {
			t.Fatalf("empty body, %s: %+v", br, r)
		}
	}
	rep := trunk.request("REPORT", "Message-ID", "m1", "Byte-Range", "5-2/10", "Status", "000 200 OK")
	trunk.write(rep)
	if f, err := caller.readErr(200 * time.Millisecond); err == nil {
		t.Fatalf("a REPORT with a bad range crossed: %+v", f)
	}
	rep = trunk.request("REPORT", "Message-ID", "m1", "Byte-Range", "1-4/4", "Status", "000 200 OK")
	rep.Flag = '+'
	trunk.write(rep)
	if got := caller.read(); got.Flag != '$' {
		t.Fatalf("flag %c", got.Flag)
	}
}

func TestPartialReportRequestsDoNotUseUpTheOpenRequests(t *testing.T) {
	cfg := testConfig()
	cfg.MaxPending = 2
	cfg.TransactionTimeout = 5 * time.Second
	g := newRig(t, cfg)
	caller, trunk, _ := g.pair()
	for i := 0; i < 6; i++ {
		m := caller.text(fmt.Sprintf("p%d", i), "x")
		m.Set("Failure-Report", "partial")
		caller.write(m)
		trunk.read()
	}
}

func TestTheRelaysOwnRefusalsFollowFailureReport(t *testing.T) {
	g := newRig(t, testConfig())
	caller, _, _ := g.pair()
	m := caller.text("fr", "x")
	m.Set("Content-Type", "application/x-evil")
	m.Set("Failure-Report", "no")
	caller.write(m)
	if f, err := caller.readErr(200 * time.Millisecond); err == nil {
		t.Fatalf("answered: %+v", f)
	}
	ka := caller.request("SEND", "Message-ID", "ka2", "Failure-Report", "partial")
	caller.write(ka)
	if f, err := caller.readErr(200 * time.Millisecond); err == nil {
		t.Fatalf("a keep-alive with partial was answered: %+v", f)
	}
}

func TestAChunkRefusedLaterDoesNotUseUpAMessageSlot(t *testing.T) {
	cfg := testConfig()
	cfg.MaxOpenMessages = 2
	g := newRig(t, cfg)
	caller, trunk, _ := g.pair()
	for i := 0; i < 4; i++ {
		m := caller.text(fmt.Sprintf("bad%d", i), "x")
		m.Set("Byte-Range", "1-1/*")
		m.Flag = '+'
		m.Set("Success-Report", "maybe")
		caller.write(m)
		if r := caller.read(); r.Status != 400 {
			t.Fatalf("%+v", r)
		}
	}
	caller.write(caller.text("fine", "ok"))
	if got := trunk.read(); string(got.Body) != "ok" {
		t.Fatalf("%+v", got)
	}
}

func TestChunksWithoutAByteRangeAreRefused(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, _ := g.pair()
	m := caller.text("nr", "x")
	m.Headers = removeHeader(m.Headers, "Byte-Range")
	m.Flag = '+'
	caller.write(m)
	if r := caller.read(); r.Status != 400 {
		t.Fatalf("%+v", r)
	}
	if f, err := trunk.readErr(150 * time.Millisecond); err == nil {
		t.Fatalf("crossed: %+v", f)
	}
}

func TestAnAnswerAfterTheLegWasTakenAgainDoesNotCrossToTheNewConnection(t *testing.T) {
	g := newRig(t, testConfig())
	caller, trunk, s := g.pair()
	m := caller.text("old", "x")
	caller.write(m)
	got := trunk.read()
	_ = caller.conn.Close()
	time.Sleep(100 * time.Millisecond)
	again := g.dial(caller.me, s.Local(0))
	again.bind()
	ans := &Frame{TID: got.TID, Status: 200, Flag: '$'}
	ans.Set("To-Path", got.Get("From-Path"))
	ans.Set("From-Path", got.Get("To-Path"))
	trunk.write(ans)
	if f, err := again.readErr(200 * time.Millisecond); err == nil {
		t.Fatalf("the new connection got %+v", f)
	}
}

func TestClosingTheRelayEndsConnectionsThatSaidNothing(t *testing.T) {
	g := newRig(t, testConfig())
	e := g.dial(URI{Host: "127.0.0.1", Port: 1, Session: "x"}, URI{Host: "127.0.0.1", Port: 2, Session: "y"})
	time.Sleep(50 * time.Millisecond)
	g.relay.Close()
	if _, err := e.readErr(100 * time.Millisecond); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("%v", err)
	}
}

// ---- the peer path of a leg that is known only when the answer arrives ----

func TestALegWhosePeerIsSetLaterIsWaitedFor(t *testing.T) {
	g := newRig(t, testConfig())
	callerURI := URI{Host: "127.0.0.1", Port: 40001, Session: "callersess"}
	trunkURI := URI{Host: "127.0.0.1", Port: 40002, Session: "trunksess"}
	s, err := g.relay.Open(LegSpec{Local: g.local(), Accept: true, Peer: []URI{callerURI}, Allow: lo()},
		LegSpec{Local: g.local(), Accept: true, Allow: lo()})
	if err != nil {
		t.Fatal(err)
	}
	caller := g.dial(callerURI, s.Local(0))
	trunk := g.dial(trunkURI, s.Local(1))
	caller.bind()
	trunk.bind()
	caller.write(caller.text("m", "help"))
	time.Sleep(80 * time.Millisecond)
	if err := s.SetPeer(1, []URI{trunkURI}); err != nil {
		t.Fatal(err)
	}
	got := trunk.read()
	if string(got.Body) != "help" || got.Get("To-Path") != trunkURI.String() {
		t.Fatalf("%+v", got)
	}
}

func TestAMessageForALegWithNoPeerPathIsRefusedAfterAWhile(t *testing.T) {
	g := newRig(t, testConfig())
	callerURI := URI{Host: "127.0.0.1", Port: 40001, Session: "callersess"}
	s, err := g.relay.Open(LegSpec{Local: g.local(), Accept: true, Peer: []URI{callerURI}, Allow: lo()},
		LegSpec{Local: g.local(), Accept: true, Allow: lo()})
	if err != nil {
		t.Fatal(err)
	}
	trunk := g.dial(URI{Host: "127.0.0.1", Port: 40002, Session: "t"}, s.Local(1))
	trunk.bind()
	caller := g.dial(callerURI, s.Local(0))
	caller.bind()
	m := caller.text("m", "x")
	caller.write(m)
	if r := caller.read(); r.Status != 481 || r.TID != m.TID {
		t.Fatalf("%+v", r)
	}
}

func TestADialledLegIsConnectedWhenItsPeerIsSet(t *testing.T) {
	g := newRig(t, testConfig())
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan struct{})
	go func() {
		if c, err := ln.Accept(); err == nil {
			close(accepted)
			_, _ = bufio.NewReader(c).Peek(1)
		}
	}()
	ap := netip.MustParseAddrPort(ln.Addr().String())
	s, err := g.relay.Open(LegSpec{Local: g.local(), Accept: true, Peer: []URI{{Host: "127.0.0.1", Port: 40001, Session: "c"}}, Allow: lo()},
		LegSpec{Local: g.local(), Accept: false, Allow: lo()})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-accepted:
		t.Fatal("connected before the peer was known")
	case <-time.After(150 * time.Millisecond):
	}
	if err := s.SetPeer(1, []URI{{Host: ap.Addr().String(), Port: int(ap.Port()), Session: "r"}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-accepted:
	case <-time.After(wait):
		t.Fatal("not connected")
	}
}

func TestSetPeerRefusesWhatOpenWouldRefuse(t *testing.T) {
	g := newRig(t, testConfig())
	g.relay.cfg.Dial = func(string) (net.Conn, error) { return nil, fmt.Errorf("must not be called") }
	g.relay.cfg.MinPeerPort = 1024
	open := func(accept bool) *Session {
		s, err := g.relay.Open(LegSpec{Local: g.local(), Accept: true, Peer: []URI{{Host: "127.0.0.1", Port: 40001, Session: "c"}}, Allow: lo()},
			LegSpec{Local: g.local(), Accept: accept, Allow: lo()})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open(false)
	for _, p := range [][]URI{
		nil,
		{{Host: "203.0.113.9", Port: 5000, Session: "r"}}, // not on the list
		{{Host: "127.0.0.1", Port: 80, Session: "r"}},     // a low port
		{{Host: "example.com", Port: 5000, Session: "r"}},
	} {
		if err := s.SetPeer(1, p); err == nil {
			t.Fatalf("accepted %+v", p)
		}
	}
	if err := s.SetPeer(2, []URI{{Host: "127.0.0.1", Port: 5000, Session: "r"}}); err == nil {
		t.Fatal("a leg that does not exist")
	}
	a := open(true)
	if err := a.SetPeer(1, []URI{{Host: "127.0.0.1", Port: 5000, Session: "r"}}); err != nil {
		t.Fatal(err)
	}
	if err := a.SetPeer(1, []URI{{Host: "127.0.0.1", Port: 5001, Session: "r"}}); err == nil {
		t.Fatal("a peer that is set twice")
	}
	a.Close()
	if err := a.SetPeer(1, []URI{{Host: "127.0.0.1", Port: 5002, Session: "r"}}); err == nil {
		t.Fatal("a closed session")
	}
}

// ---- review of the control interface ----

func TestTheRelayNeverConnectsToItsOwnAddresses(t *testing.T) {
	cfg := testConfig()
	cfg.OwnAddresses = []netip.Addr{netip.MustParseAddr("203.0.113.5")}
	g := newRig(t, cfg)
	g.relay.cfg.Dial = func(string) (net.Conn, error) { return nil, fmt.Errorf("must not be called") }
	g.relay.cfg.MinPeerPort = 1024
	all := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	spec := LegSpec{Local: URI{Host: "203.0.113.77", Port: 2855}, Accept: true, Peer: []URI{{Host: "198.51.100.1", Port: 40000, Session: "p"}}, Allow: all}
	for _, host := range []string{"203.0.113.5", "203.0.113.77"} { // a listen address, and the address the session itself advertises
		out := LegSpec{Local: URI{Host: "203.0.113.77", Port: 2855}, Accept: false, Peer: []URI{{Host: host, Port: 2855, Session: "p"}}, Allow: all}
		if _, err := g.relay.Open(spec, out); err == nil {
			t.Fatalf("a leg to %s opened", host)
		}
		out.Peer = nil
		s, err := g.relay.Open(spec, out)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SetPeer(1, []URI{{Host: host, Port: 2855, Session: "p"}}); err == nil {
			t.Fatalf("SetPeer accepted %s", host)
		}
	}
}

func TestSetPeerDialsWhatItChecked(t *testing.T) {
	g := newRig(t, testConfig())
	g.relay.cfg.MinPeerPort = 1024
	dialed := make(chan string, 64)
	g.relay.cfg.Dial = func(addr string) (net.Conn, error) { dialed <- addr; return nil, fmt.Errorf("no") }
	for i := 0; i < 20; i++ {
		s, err := g.relay.Open(LegSpec{Local: g.local(), Accept: true, Peer: []URI{{Host: "127.0.0.1", Port: 40001, Session: "c"}}, Allow: lo()},
			LegSpec{Local: g.local(), Accept: false, Allow: lo()})
		if err != nil {
			t.Fatal(err)
		}
		p := []URI{{Host: "127.0.0.1", Port: 5000, Session: "r"}}
		if err := s.SetPeer(1, p); err != nil {
			t.Fatal(err)
		}
		p[0].Host, p[0].Port = "203.0.113.9", 22 // the caller reuses its slice
		if got := <-dialed; got != "127.0.0.1:5000" {
			t.Fatalf("dialed %s", got)
		}
	}
}

type tempErr struct{}

func (tempErr) Error() string   { return "too many open files" }
func (tempErr) Timeout() bool   { return false }
func (tempErr) Temporary() bool { return true }

type flakyListener struct {
	net.Listener
	n atomic.Int32
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.n.Add(1) <= 3 {
		return nil, tempErr{}
	}
	return l.Listener.Accept()
}

func TestAcceptingGoesOnAfterATemporaryError(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := NewRelay(testConfig())
	t.Cleanup(r.Close)
	errc := make(chan error, 1)
	go func() { errc <- r.Serve(&flakyListener{Listener: ln}) }()
	c, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	select {
	case err := <-errc:
		t.Fatalf("Serve ended: %v", err)
	case <-time.After(600 * time.Millisecond):
	}
	_ = c.SetReadDeadline(time.Now().Add(wait))
	if _, err := bufio.NewReader(c).Peek(1); err == nil || strings.Contains(err.Error(), "refused") {
		t.Fatalf("the connection was not taken up: %v", err) // it is closed after BindTimeout, for it said nothing: that is taking it up
	}
}
