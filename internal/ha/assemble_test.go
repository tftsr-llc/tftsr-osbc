// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type listenLog struct {
	asked []netip.AddrPort
	conns []*net.UDPConn
	failN int // the call with this number (1-based) fails; 0: none
}

func (l *listenLog) listen(t *testing.T) func(netip.AddrPort) (*net.UDPConn, error) {
	return func(a netip.AddrPort) (*net.UDPConn, error) {
		l.asked = append(l.asked, a)
		if l.failN == len(l.asked) {
			return nil, errors.New("address in use")
		}
		c := loopUDP(t)
		l.conns = append(l.conns, c)
		return c, nil
	}
}

func testKey() []byte {
	k := make([]byte, KeySize)
	for i := range k {
		k[i] = byte(i + 1) //nolint:gosec // a test key
	}
	return k
}

func wiring(t *testing.T, l *listenLog) Wiring {
	return Wiring{
		Key: testKey(), Epoch: 7, Now: time.Now, Listen: l.listen(t), Net: &fakeNet{}, Alarms: &liveAlarms{},
		Gateway: func(context.Context) bool { return true }, Logf: func(string, ...any) {}, Uptime: upAt(time.Hour),
	}
}

func TestTheServiceOfANodeIsMadeFromItsRuntime(t *testing.T) {
	rt, err := RuntimeFrom(fullConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	l := &listenLog{}
	svc, closer, err := Assemble(rt, wiring(t, l))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closer.Close() }()
	// one socket on each of this node's two path addresses, on the heartbeat port
	if len(l.asked) != 2 || l.asked[0] != netip.AddrPortFrom(rt.Link.Local, HeartbeatPort) || l.asked[1] != netip.AddrPortFrom(rt.Second.Local, HeartbeatPort) {
		t.Fatalf("%v", l.asked)
	}
	n, r := svc.Node, svc.Runner
	if n.ID != 1 || n.PeerID != 2 || n.Policy != HoldOnFenceFailure || n.Dead != 3*time.Second || n.HoldDownFor != 3*time.Second || n.Fence == nil || n.Gateway == nil || n.Now == nil {
		t.Errorf("%+v", n)
	}
	if r.Interval != 500*time.Millisecond || len(r.Endpoints) != 2 || r.Endpoints[0].Path != PathLink || r.Endpoints[1].Path != PathSecond ||
		r.Endpoints[0].Peer != netip.AddrPortFrom(rt.Link.Peer, HeartbeatPort) || r.Endpoints[1].Peer != netip.AddrPortFrom(rt.Second.Peer, HeartbeatPort) ||
		r.Endpoints[0].Conn != l.conns[0] || r.Endpoints[1].Conn != l.conns[1] || r.Tracker.Dead() != 3*time.Second || r.State == nil {
		t.Errorf("%+v", r)
	}
	if svc.Tick != 500*time.Millisecond && svc.Tick > time.Second {
		t.Errorf("tick %v", svc.Tick)
	}
	// the node of id 2 has the other peer id
	rt.NodeID = 2
	l2 := &listenLog{}
	svc2, c2, err := Assemble(rt, wiring(t, l2))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close() }()
	if svc2.Node.ID != 2 || svc2.Node.PeerID != 1 {
		t.Errorf("%d %d", svc2.Node.ID, svc2.Node.PeerID)
	}
}

func TestNoFenceInTheRuntimeIsNoFenceInTheNode(t *testing.T) {
	rt, _ := RuntimeFrom(fullConfig(t))
	rt.Fence = nil
	l := &listenLog{}
	svc, closer, err := Assemble(rt, wiring(t, l))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closer.Close() }()
	if svc.Node.Fence != nil {
		t.Error("a fence from nothing")
	}
}

func TestASocketThatCannotBeBoundStopsTheAssemblyAndClosesTheOthers(t *testing.T) {
	rt, _ := RuntimeFrom(fullConfig(t))
	l := &listenLog{failN: 2}
	if _, _, err := Assemble(rt, wiring(t, l)); err == nil {
		t.Fatal("assembled without the second path")
	}
	if len(l.conns) != 1 {
		t.Fatal(len(l.conns))
	}
	if _, err := l.conns[0].WriteToUDPAddrPort([]byte{1}, netip.MustParseAddrPort("127.0.0.1:9")); err == nil {
		t.Error("the first socket is still open")
	}
}

func TestTheCloserClosesTheSockets(t *testing.T) {
	rt, _ := RuntimeFrom(fullConfig(t))
	l := &listenLog{}
	_, closer, err := Assemble(rt, wiring(t, l))
	if err != nil {
		t.Fatal(err)
	}
	if err := closer.Close(); err != nil {
		t.Error(err)
	}
	for _, c := range l.conns {
		if _, err := c.WriteToUDPAddrPort([]byte{1}, netip.MustParseAddrPort("127.0.0.1:9")); err == nil {
			t.Error("a socket is still open")
		}
	}
}

func TestAssemblyRefusesWhatItNeeds(t *testing.T) {
	rt, _ := RuntimeFrom(fullConfig(t))
	for name, mut := range map[string]func(*Wiring){
		"no key":      func(w *Wiring) { w.Key = nil },
		"a short key": func(w *Wiring) { w.Key = w.Key[:5] },
		"no epoch":    func(w *Wiring) { w.Epoch = 0 },
		"no listen":   func(w *Wiring) { w.Listen = nil },
		"no alarms":   func(w *Wiring) { w.Alarms = nil },
		"no log":      func(w *Wiring) { w.Logf = nil },
	} {
		l := &listenLog{}
		w := wiring(t, l)
		mut(&w)
		if _, _, err := Assemble(rt, w); err == nil {
			t.Errorf("%s: assembled", name)
		}
		for _, c := range l.conns {
			_ = c.Close()
		}
	}
	bad := rt
	bad.NodeID = 5
	if _, _, err := Assemble(bad, wiring(t, &listenLog{})); err == nil {
		t.Error("a runtime that is not valid")
	}
}

func TestADefaultRunnerIsForTheRealThing(t *testing.T) {
	w := Wiring{}
	w.fill(Runtime{Gateway: netip.MustParseAddr("192.0.2.1")})
	if w.Net == nil || w.Gateway == nil || w.Listen == nil || w.Now == nil {
		t.Errorf("%+v", w)
	}
}

func TestTheHeartbeatRunnerReportsWhatItCannotSendAndWhatItRefuses(t *testing.T) {
	rt, _ := RuntimeFrom(fullConfig(t))
	var lines []string
	w := wiring(t, &listenLog{})
	w.Logf = func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }
	svc, closer, err := Assemble(rt, w)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closer.Close() }()
	if svc.Runner.OnSendError == nil || svc.Runner.OnRefused == nil {
		t.Fatal("the runner is not wired to report")
	}
	svc.Runner.OnSendError(PathSecond, errors.New("network is unreachable"))
	svc.Runner.OnRefused(PathLink, errors.New("not authentic"))
	if len(lines) != 2 || !strings.Contains(lines[0], "network is unreachable") || !strings.Contains(lines[1], "not authentic") {
		t.Fatalf("%q", lines)
	}
	// the same report a thousand times is not a thousand lines (a flood of packets from a host that is not the peer)
	for i := 0; i < 1000; i++ {
		svc.Runner.OnRefused(PathLink, errors.New("not authentic"))
		svc.Runner.OnSendError(PathSecond, errors.New("network is unreachable"))
	}
	if len(lines) > 4 {
		t.Errorf("%d lines", len(lines))
	}
}

func TestTheGatewayProbeIsDoneBeforeTheNextStep(t *testing.T) {
	for hb, want := range map[time.Duration]time.Duration{100 * time.Millisecond: 80 * time.Millisecond, 500 * time.Millisecond: 400 * time.Millisecond, 5 * time.Second: 900 * time.Millisecond} {
		rt := Runtime{HeartbeatMS: int(hb / time.Millisecond)}
		if got := probeTimeout(rt); got != want {
			t.Errorf("heartbeat %v: %v, want %v", hb, got, want)
		}
	}
}

func TestTheControlSocketIsMadeWhenTheWiringNamesIt(t *testing.T) {
	rt, err := RuntimeFrom(fullConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	w := wiring(t, &listenLog{})
	w.Control = &ControlSetup{UID: 4242, Socket: "/run/osbc-ha-sync/control.sock"}
	svc, closer, err := Assemble(rt, w)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closer.Close() }()
	if svc.Control == nil || svc.Control.UID != 4242 || svc.Control.Node != SwitchNode(svc.Node) || svc.Control.Socket != "/run/osbc-ha-sync/control.sock" {
		t.Errorf("%+v", svc.Control)
	}
	w.Control = nil
	svc2, c2, err := Assemble(rt, wiring(t, &listenLog{}))
	if err != nil || svc2.Control != nil {
		t.Errorf("%v %+v", err, svc2.Control)
	}
	_ = c2.Close()
}

func TestTheFenceOfARedfishRuntimeIsTheRedfishOne(t *testing.T) {
	if FenceFor(&RuntimeFence{Method: "redfish", Address: netip.MustParseAddr("10.0.0.60")}) == nil || FenceFor(&RuntimeFence{Address: netip.MustParseAddr("10.0.0.60")}) == nil {
		t.Fatal("no fence")
	}
	// a runtime that names redfish with nothing else is refused when it acts, before any request
	if err := FenceFor(&RuntimeFence{Method: "redfish", Address: netip.MustParseAddr("10.0.0.60")})(context.Background()); err == nil {
		t.Error("an unusable redfish fence ran")
	}
}

func TestTheFenceOfAProxmoxRuntimeIsTheProxmoxOne(t *testing.T) {
	fn := FenceFor(&RuntimeFence{Method: "proxmox", Address: netip.MustParseAddr("10.0.0.60")})
	if fn == nil {
		t.Fatal("no fence")
	}
	// a runtime that names proxmox with nothing else is refused when it acts, before any request
	if err := fn(context.Background()); err == nil {
		t.Error("an unusable proxmox fence ran")
	}
}
