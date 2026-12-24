// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func freePort(t *testing.T) uint16 {
	t.Helper()
	ln, err := listenUnixTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return uint16(ln.Addr().(*net.TCPAddr).Port) //nolint:gosec // a port
}

func listenUnixTCP() (net.Listener, error) {
	return (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
}

type relayRig struct {
	out, in string // the sockets of the node
	relay   *Relay
}

// twoRelays makes the relays of two nodes that talk over loopback, and the "management service" of the second answers on its replica socket.
func twoRelays(t *testing.T, k1, k2 []byte, handle func(context.Context, []byte) ([]byte, error)) (*relayRig, *relayRig) {
	t.Helper()
	asUID(t, 1234)
	p1, p2 := freePort(t), freePort(t)
	lo := netip.MustParseAddr("127.0.0.1")
	mk := func(self int, key []byte, mine, theirs uint16) *relayRig {
		r := &relayRig{out: sockPath(t), in: sockPath(t)}
		r.relay = &Relay{Key: key, Self: self, PeerID: 3 - self, Listen: netip.AddrPortFrom(lo, mine), Peer: netip.AddrPortFrom(lo, theirs),
			OutSocket: r.out, InSocket: r.in, APIUID: 1234, Logf: func(string, ...any) {}}
		return r
	}
	a, b := mk(1, k1, p1, p2), mk(2, k2, p2, p1)
	for _, r := range []*relayRig{a, b} {
		// the management service of the node: it listens on the socket the relay calls
		ln, err := ListenLocal(r.in, 0o660)
		if err != nil {
			t.Fatal(err)
		}
		s := &LocalServer{UID: 1234, Handle: handle}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { _ = s.Serve(ctx, ln); close(done) }()
		t.Cleanup(func() { cancel(); <-done })
		rctx, rcancel := context.WithCancel(context.Background())
		rdone := make(chan error, 1)
		go func() { rdone <- r.relay.Run(rctx) }()
		t.Cleanup(func() {
			rcancel()
			if err := <-rdone; err != nil {
				t.Log(err)
			}
		})
	}
	// the sockets of the relays appear when they run
	waitFor(t, func() bool { return socketExists(a.out) && socketExists(b.out) })
	return a, b
}

func TestRelayCarriesARequestToThePeersManagementServiceAndBack(t *testing.T) {
	k := syncKey(1)
	a, _ := twoRelays(t, k, k, func(_ context.Context, req []byte) ([]byte, error) { return append([]byte("peer:"), req...), nil })
	out, err := LocalCall(context.Background(), a.out, 1234, []byte("offer"), 10*time.Second)
	if err != nil || string(out) != "peer:offer" {
		t.Fatalf("%q %v", out, err)
	}
}

func TestRelayCarriesTheRefusalOfThePeer(t *testing.T) {
	k := syncKey(1)
	a, _ := twoRelays(t, k, k, func(context.Context, []byte) ([]byte, error) { return nil, errors.New("no: not the standby") })
	_, err := LocalCall(context.Background(), a.out, 1234, []byte("offer"), 10*time.Second)
	var re *SyncRefused
	if !errors.As(err, &re) || !strings.HasPrefix(re.Reason, RelayPeerPrefix) || !strings.Contains(re.Reason, "not the standby") {
		t.Fatalf("%v", err)
	}
}

func TestRelayWithAnotherKeyReachesNoOne(t *testing.T) {
	called := make(chan struct{}, 1)
	a, _ := twoRelays(t, syncKey(1), syncKey(2), func(context.Context, []byte) ([]byte, error) { called <- struct{}{}; return nil, nil })
	_, err := LocalCall(context.Background(), a.out, 1234, []byte("offer"), 10*time.Second)
	var re *SyncRefused
	if !errors.As(err, &re) || !strings.HasPrefix(re.Reason, RelayUnreachablePrefix) || strings.ContainsAny(re.Reason, "0123456789") {
		t.Fatalf("a failure to reach the peer is not told as one, or carries the host's text: %v", err)
	}
	select {
	case <-called:
		t.Fatal("the peer's management service was called")
	default:
	}
}

func TestRelayNeedsWhatItNeeds(t *testing.T) {
	good := Relay{Key: syncKey(1), Self: 1, PeerID: 2, Listen: netip.MustParseAddrPort("127.0.0.1:1"), Peer: netip.MustParseAddrPort("127.0.0.1:2"),
		OutSocket: "/x/a", InSocket: "/x/b", APIUID: 5, Logf: func(string, ...any) {}}
	if err := good.check(); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Relay){
		"no key":      func(r *Relay) { r.Key = nil },
		"same ids":    func(r *Relay) { r.PeerID = 1 },
		"no listen":   func(r *Relay) { r.Listen = netip.AddrPort{} },
		"no peer":     func(r *Relay) { r.Peer = netip.AddrPort{} },
		"no socket":   func(r *Relay) { r.OutSocket = "" },
		"same socket": func(r *Relay) { r.InSocket = r.OutSocket },
		"no log":      func(r *Relay) { r.Logf = nil },
		"root":        func(r *Relay) { r.APIUID = 0 },
		"overflow":    func(r *Relay) { r.APIUID = overflowUID },
	} {
		r := good
		mod(&r)
		if err := r.check(); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

func TestAServiceRunsItsRelayAndStopsIt(t *testing.T) {
	asUID(t, 1234)
	p := newLoopPair(t, true)
	out := sockPath(t)
	port := freePort(t)
	lo := netip.MustParseAddr("127.0.0.1")
	p.svc[0].Relay = &Relay{Key: syncKey(1), Self: 1, PeerID: 2, Listen: netip.AddrPortFrom(lo, port), Peer: netip.AddrPortFrom(lo, port+1), OutSocket: out, InSocket: sockPath(t), APIUID: 1234,
		Logf: func(string, ...any) {}}
	p.start(t, 0)
	waitFor(t, func() bool { return socketExists(out) })
	p.cancel[0]()
	for range p.done[0] {
	}
	if socketExists(out) {
		t.Fatal("the relay's socket was left behind")
	}
}

func socketExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// socketReady is true once the socket accepts a connection. The file shows up at bind, before listen, so a dial that follows only the file can be refused.
func socketReady(p string) bool {
	c, err := (&net.Dialer{Timeout: time.Second}).DialContext(context.Background(), "unix", p)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	for i := 0; i < 1500; i++ {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out waiting")
}

func TestAssembleMakesTheRelayOnlyWhenAsked(t *testing.T) {
	rt, err := RuntimeFrom(fullConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	w := wiring(t, &listenLog{})
	svc, c, err := Assemble(rt, w)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if svc.Relay != nil {
		t.Fatal("a relay without being asked")
	}
	w = wiring(t, &listenLog{})
	w.Relay = &RelaySetup{APIUID: 77, OutSocket: "/run/a.sock", InSocket: "/run/b.sock"}
	svc, c, err = Assemble(rt, w)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	r := svc.Relay
	if r == nil || r.Self != rt.NodeID || r.PeerID != 3-rt.NodeID || r.Listen != netip.AddrPortFrom(rt.Link.Local, 7912) || r.Peer != netip.AddrPortFrom(rt.Link.Peer, 7912) ||
		r.Local != rt.Link.Local || r.APIUID != 77 || r.OutSocket != "/run/a.sock" || r.InSocket != "/run/b.sock" || len(r.Key) != KeySize {
		t.Fatalf("%+v", r)
	}
	if err := r.check(); err != nil {
		t.Fatalf("the relay of the runtime is not valid: %v", err)
	}
}

func TestAnUnreachableManagementServiceIsNotTheStandbysWordsToThePeer(t *testing.T) {
	k := syncKey(1)
	a, b := twoRelays(t, k, k, func(context.Context, []byte) ([]byte, error) { return []byte("ok"), nil })
	_ = os.Remove(b.in) // the management service of the standby is gone
	_, err := LocalCall(context.Background(), a.out, 1234, []byte("offer"), 10*time.Second)
	var re *SyncRefused
	if !errors.As(err, &re) || !strings.Contains(re.Reason, "could not be reached") || strings.Contains(re.Reason, b.in) {
		t.Fatalf("%v", err)
	}
}

func TestKeepRunsTheRelayAgainAfterAFailure(t *testing.T) {
	old := retryRelayFor
	retryRelayFor = 50 * time.Millisecond
	defer func() { retryRelayFor = old }()
	asUID(t, 1234)
	p := freePort(t)
	lo := netip.MustParseAddr("127.0.0.1")
	out := sockPath(t)
	var logged int32
	var mu sync.Mutex
	r := &Relay{Key: syncKey(1), Self: 1, PeerID: 2, Listen: netip.AddrPortFrom(lo, p), Peer: netip.AddrPortFrom(lo, p+1), OutSocket: out, InSocket: sockPath(t), APIUID: 1234,
		Logf: func(string, ...any) { mu.Lock(); logged++; mu.Unlock() }}
	// the port is taken: the relay cannot start until it is free
	hold, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", r.Listen.String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Keep(ctx); close(done) }()
	time.Sleep(200 * time.Millisecond)
	if socketExists(out) {
		t.Fatal("it ran with the port taken")
	}
	_ = hold.Close()
	waitFor(t, func() bool { return socketExists(out) })
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if logged == 0 {
		t.Fatal("the failure was not logged")
	}
}

func TestAManagementServiceThatAnswersTooLateIsAnUnknownOutcomeNotAnUnreachableOne(t *testing.T) {
	old := peerHandlerWait
	peerHandlerWait = 300 * time.Millisecond
	defer func() { peerHandlerWait = old }()
	k := syncKey(1)
	release := make(chan struct{})
	defer close(release)
	a, _ := twoRelays(t, k, k, func(context.Context, []byte) ([]byte, error) { <-release; return nil, nil })
	_, err := LocalCall(context.Background(), a.out, 1234, []byte("offer"), 20*time.Second)
	var re *SyncRefused
	if !errors.As(err, &re) || !strings.Contains(re.Reason, "outcome is not known") {
		t.Fatalf("%v", err)
	}
}

func TestTheTimesNestFromTheInsideOut(t *testing.T) {
	if peerHandlerWait >= defaultHandleTime || defaultHandleTime >= defaultClientTime || defaultClientTime >= forwardHandler || forwardHandler >= ForwardWait {
		t.Fatalf("%v %v %v %v %v", peerHandlerWait, defaultHandleTime, defaultClientTime, forwardHandler, ForwardWait)
	}
}

func TestRelayRefusesItsOwnUserAndTheSameSocketWrittenTwoWays(t *testing.T) {
	good := Relay{Key: syncKey(1), Self: 1, PeerID: 2, Listen: netip.MustParseAddrPort("127.0.0.1:1"), Peer: netip.MustParseAddrPort("127.0.0.1:2"),
		OutSocket: "/x/a.sock", InSocket: "/x/b.sock", APIUID: os.Geteuid() + 1, Logf: func(string, ...any) {}}
	if os.Geteuid()+1 == overflowUID {
		t.Skip()
	}
	if err := good.check(); err != nil {
		t.Fatal(err)
	}
	own := good
	own.APIUID = os.Geteuid()
	if own.APIUID > 0 && own.check() == nil {
		t.Error("the relay's own user was taken for the management service")
	}
	same := good
	same.InSocket = "/x/./a.sock"
	if same.check() == nil {
		t.Error("two spellings of one socket were taken for two")
	}
}

// The port for the peer is opened before the socket of the management service is made: whoever finds the socket (a test that waits for
// two relays, as much as the service) can count on this node answering its peer. A test failed because it could not.
func TestTheRelayListensForItsPeerBeforeItOffersItsSocket(t *testing.T) {
	ln, err := listenUnixTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	taken := netip.MustParseAddrPort(ln.Addr().String())
	r := &Relay{Key: syncKey(1), Self: 1, PeerID: 2, Listen: taken, Peer: netip.MustParseAddrPort("127.0.0.1:2"),
		OutSocket: filepath.Join(t.TempDir(), "missing", "out.sock"), InSocket: sockPath(t), APIUID: 1234, Logf: func(string, ...any) {}}
	// both cannot be had: the error is that of what is tried first
	if err := r.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "address already in use") {
		t.Errorf("%v", err)
	}
}

func TestASwitchoverRequestOfThePeerIsAnsweredByTheHASideAndNeverReachesTheManagementService(t *testing.T) {
	k := syncKey(1)
	reached := make(chan struct{}, 1)
	a, b := twoRelays(t, k, k, func(context.Context, []byte) ([]byte, error) { reached <- struct{}{}; return nil, nil })
	asked := 0
	b.relay.OnSwitchRequest = func() error { asked++; return nil }
	if err := a.relay.AskPeerSwitch(context.Background()); err != nil || asked != 1 {
		t.Fatalf("%v %d", err, asked)
	}
	b.relay.OnSwitchRequest = func() error { return errors.New("the standby says it is not ready to take over") }
	err := a.relay.AskPeerSwitch(context.Background())
	var re *SyncRefused
	if !errors.As(err, &re) || !strings.Contains(re.Reason, "not ready") {
		t.Fatalf("%v", err)
	}
	phrase := ""
	b.relay.OnSwitchConfirmed = func(p string) error { phrase = p; return nil }
	if err := a.relay.AskPeerSwitchConfirmed(context.Background(), SwitchoverPhrase(2)); err != nil || phrase != SwitchoverPhrase(2) || asked != 1 {
		t.Fatalf("%v %q %d", err, phrase, asked)
	}
	b.relay.OnSwitchRequest = nil
	if err := a.relay.AskPeerSwitch(context.Background()); err == nil {
		t.Fatal("a node with no one to take the request accepted it")
	}
	select {
	case <-reached:
		t.Fatal("the request went to the management service")
	default:
	}
}

func TestASwitchoverRequestWithAnotherKeyIsNotHonoured(t *testing.T) {
	a, b := twoRelays(t, syncKey(1), syncKey(2), func(context.Context, []byte) ([]byte, error) { return nil, nil })
	asked := 0
	b.relay.OnSwitchRequest = func() error { asked++; return nil }
	if err := a.relay.AskPeerSwitch(context.Background()); err == nil || asked != 0 {
		t.Fatalf("%v %d", err, asked)
	}
}

func TestTheManagementServiceCannotSendTheSwitchoverRequestThroughTheRelay(t *testing.T) {
	k := syncKey(1)
	a, b := twoRelays(t, k, k, func(context.Context, []byte) ([]byte, error) { return nil, nil })
	asked := 0
	b.relay.OnSwitchRequest = func() error { asked++; return nil }
	if _, err := LocalCall(context.Background(), a.out, 1234, switchRequestMsg, 5*time.Second); err == nil || asked != 0 {
		t.Fatalf("%v %d", err, asked)
	}
}

func TestAnUnansweredSwitchoverRequestIsAnUnknownOutcomeNotARefusal(t *testing.T) {
	k := syncKey(1)
	a, _ := twoRelays(t, k, syncKey(2), func(context.Context, []byte) ([]byte, error) { return nil, nil })
	err := a.relay.AskPeerSwitch(context.Background())
	var re *SyncRefused
	if !errors.As(err, &re) || !strings.HasPrefix(re.Reason, "timed out") {
		t.Fatalf("%v", err)
	}
}
