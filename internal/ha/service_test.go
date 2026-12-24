// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

type liveVIP struct {
	held       atomic.Bool
	released   atomic.Int32
	ctxAtClose atomic.Bool // the context a release was given was already done
	releaseErr atomic.Bool
}

func (v *liveVIP) Take(context.Context) error { v.held.Store(true); return nil }
func (v *liveVIP) Release(ctx context.Context) error {
	if ctx.Err() != nil {
		v.ctxAtClose.Store(true)
	}
	v.released.Add(1)
	if v.releaseErr.Load() {
		return errors.New("busy")
	}
	v.held.Store(false)
	return nil
}
func (v *liveVIP) Present(context.Context) (int, int, error) {
	if v.held.Load() {
		return 1, 1, nil
	}
	return 0, 1, nil
}

type liveAlarms struct {
	mu    sync.Mutex
	conds []alarm.Condition
}

func (a *liveAlarms) Sync(_ []string, c []alarm.Condition) error {
	a.mu.Lock()
	a.conds = c
	a.mu.Unlock()
	return nil
}
func (a *liveAlarms) has(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, c := range a.conds {
		if c.ID == id {
			return true
		}
	}
	return false
}

func loopUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("no loopback sockets: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func addrPortOf(c *net.UDPConn) netip.AddrPort { return c.LocalAddr().(*net.UDPAddr).AddrPort() }

// pair is two real services over loopback sockets (two paths), with a fake address holder, alarms and fence for each.
type loopPair struct {
	conns  [2][2]*net.UDPConn
	probe  [2]func(context.Context) bool
	svc    [2]*Service
	vip    [2]*liveVIP
	alarms [2]*liveAlarms
	fenced [2]atomic.Int32
	cancel [2]context.CancelFunc
	done   [2]chan error
}

func newLoopPair(t *testing.T, fenceOK bool) *loopPair {
	t.Helper()
	p := &loopPair{}
	key := bytesKey()
	l1, l2, s1, s2 := loopUDP(t), loopUDP(t), loopUDP(t), loopUDP(t) // node 1's link and second sockets, node 2's
	conns := [2][2]*net.UDPConn{{l1, s1}, {l2, s2}}
	p.conns = conns
	peers := [2][2]netip.AddrPort{{addrPortOf(l2), addrPortOf(s2)}, {addrPortOf(l1), addrPortOf(s1)}}
	const interval = 50 * time.Millisecond
	dead := 5*interval + DeadMargin + 100*time.Millisecond
	for i := 0; i < 2; i++ {
		id := i + 1
		tr, err := NewTracker(id, key, 1000+uint64(id), dead) //nolint:gosec // a test: id is 1 or 2
		if err != nil {
			t.Fatal(err)
		}
		p.vip[i], p.alarms[i] = &liveVIP{}, &liveAlarms{}
		n := &Node{ID: id, PeerID: 3 - id, Peers: tr, VIP: p.vip[i], Alarms: p.alarms[i], Dead: dead, HoldDownFor: dead, Policy: HoldOnFenceFailure, Memory: &fakeMemory{formed: true},
			Gateway: func(ctx context.Context) bool {
				if f := p.probe[i]; f != nil {
					return f(ctx)
				}
				return true
			}, Now: time.Now}
		n.Fence = func(context.Context) error {
			p.fenced[i].Add(1)
			if !fenceOK {
				return errors.New("no")
			}
			return nil
		}
		r := &Runner{Tracker: tr, State: n.State, Interval: interval, Endpoints: []Endpoint{{Path: PathLink, Conn: conns[i][0], Peer: peers[i][0]}, {Path: PathSecond, Conn: conns[i][1], Peer: peers[i][1]}}}
		p.svc[i] = &Service{Node: n, Runner: r, Tick: 20 * time.Millisecond, Logf: func(string, ...any) {}}
	}
	return p
}

func (p *loopPair) start(t *testing.T, i int) {
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel[i], p.done[i] = cancel, make(chan error, 1)
	go func() { p.done[i] <- p.svc[i].Run(ctx); close(p.done[i]) }()
	t.Cleanup(func() {
		cancel()
		for range p.done[i] {
		}
	})
}

// crash closes the sockets of node i and stops it: nothing it says after that reaches the peer.
func (p *loopPair) crash(i int) {
	for _, c := range p.conns[i] {
		_ = c.Close()
	}
	p.cancel[i]()
	for range p.done[i] {
	}
}

// restart is the machine of node i coming back after a crash: a new process, on the same addresses.
func (p *loopPair) restart(t *testing.T, i int) *Node {
	t.Helper()
	old := p.svc[i]
	tr, err := NewTracker(i+1, bytesKey(), 9000, old.Node.Dead)
	if err != nil {
		t.Fatal(err)
	}
	p.vip[i], p.alarms[i] = &liveVIP{}, &liveAlarms{}
	n := &Node{ID: old.Node.ID, PeerID: old.Node.PeerID, Peers: tr, VIP: p.vip[i], Alarms: p.alarms[i], Fence: old.Node.Fence, Dead: old.Node.Dead, HoldDownFor: old.Node.HoldDownFor,
		Policy: old.Node.Policy, Memory: old.Node.Memory, Gateway: old.Node.Gateway, Now: time.Now}
	eps := append([]Endpoint(nil), old.Runner.Endpoints...)
	for j := range eps {
		c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addrPortOf(p.conns[i][j])))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		eps[j].Conn, p.conns[i][j] = c, c
	}
	p.svc[i] = &Service{Node: n, Runner: &Runner{Tracker: tr, State: n.State, Interval: old.Runner.Interval, Endpoints: eps}, Tick: old.Tick, Logf: old.Logf}
	p.start(t, i)
	return n
}

func bytesKey() []byte {
	key := bytes.Repeat([]byte{1, 2, 3, 4}, 8)
	key[5] = 9
	return key
}

func within(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timed out: %s", what)
}

func TestTwoServicesOverLoopbackOneActiveOneStandbyThenFailover(t *testing.T) {
	p := newLoopPair(t, true)
	p.start(t, 0)
	p.start(t, 1)
	within(t, "node 1 active and node 2 a standby", func() bool {
		return p.svc[0].Node.State().Role == Active && p.svc[1].Node.State().Role == Standby && p.vip[0].held.Load() && !p.vip[1].held.Load()
	})
	within(t, "node 2 to have heard the term of node 1", func() bool { return p.svc[1].Node.Peers.Peer(time.Now()).Term == 1 })
	time.Sleep(60 * time.Millisecond) // and its decision loop to have looked at it
	if p.fenced[0].Load()+p.fenced[1].Load() != 0 {
		t.Error("a node was fenced at start")
	}
	// node 1 crashes: its sockets are gone, so it says nothing more (what its stop hook does is not heard); node 2 fences it and takes over
	p.crash(0)
	if p.vip[0].held.Load() {
		t.Error("the stopped node kept its addresses")
	}
	within(t, "node 2 active after fencing", func() bool { return p.svc[1].Node.State().Role == Active && p.vip[1].held.Load() })
	if p.fenced[1].Load() != 1 {
		t.Errorf("%d fences", p.fenced[1].Load())
	}
	if !p.alarms[1].has("ha.failover") || !p.alarms[1].has("ha.peer.lost") {
		t.Error("no alarms for the failover")
	}
	if p.svc[1].Node.State().Term < 2 {
		t.Errorf("term %d", p.svc[1].Node.State().Term)
	}
}

func TestAFailedFenceKeepsTheStandbyAStandby(t *testing.T) {
	p := newLoopPair(t, false)
	p.start(t, 0)
	p.start(t, 1)
	within(t, "a pair", func() bool { return p.svc[0].Node.State().Role == Active && p.svc[1].Node.State().Role == Standby })
	p.crash(0)
	within(t, "the hold alarm", func() bool { return p.alarms[1].has("ha.fence.hold") && p.alarms[1].has("ha.fence.failed") })
	if p.svc[1].Node.State().Role != Standby || p.vip[1].held.Load() {
		t.Error("took over without a fence")
	}
}

func TestAServiceThatCannotStartReturnsTheError(t *testing.T) {
	p := newLoopPair(t, true)
	p.svc[0].Runner.Interval = time.Millisecond // below the minimum
	if err := p.svc[0].Run(context.Background()); err == nil {
		t.Error("a runner that cannot run was started")
	}
	if p.vip[0].held.Load() {
		t.Error("a service that did not run holds addresses")
	}
	bad := &Service{}
	if err := bad.Run(context.Background()); err == nil {
		t.Error("an empty service ran")
	}
}

func TestTheStopHookReleasesTheAddressesAndTheNodeIsAStandbyAfterwards(t *testing.T) {
	p := newLoopPair(t, true)
	p.start(t, 0)
	within(t, "active alone", func() bool { return p.vip[0].held.Load() })
	p.cancel[0]()
	for range p.done[0] {
	}
	if p.vip[0].held.Load() || p.svc[0].Node.State().Role != Standby {
		t.Error("not released")
	}
}

func TestErrorsAreLoggedOnceAMinuteAndWhenTheyChange(t *testing.T) {
	var lines []string
	now := time.Unix(0, 0)
	l := &rateLog{logf: func(f string, a ...any) { lines = append(lines, f) }, now: func() time.Time { return now }}
	l.err(errors.New("a"))
	l.err(errors.New("a"))
	now = now.Add(30 * time.Second)
	l.err(errors.New("a"))
	if len(lines) != 1 {
		t.Errorf("%d lines", len(lines))
	}
	l.err(errors.New("b"))
	now = now.Add(61 * time.Second)
	l.err(errors.New("b"))
	if len(lines) != 3 {
		t.Errorf("%d lines", len(lines))
	}
	l.err(nil)
	l.err(errors.New("b"))
	if len(lines) != 4 {
		t.Errorf("a cleared error was not logged again: %d", len(lines))
	}
}

func TestTheStatusFileHoldsTheConditionsAndIsReplacedAtomically(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "status.json")
	now := time.Unix(1700000000, 0)
	w := &StatusFile{Path: path, Now: func() time.Time { return now }}
	if err := w.Sync([]string{"ha.peer.lost"}, []alarm.Condition{{ID: "ha.peer.lost", Key: "ha", Detail: "x"}}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path) //nolint:gosec // a test file
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Time       time.Time         `json:"time"`
		Conditions []alarm.Condition `json:"conditions"`
	}
	if err := json.Unmarshal(b, &got); err != nil || len(got.Conditions) != 1 || got.Conditions[0].ID != "ha.peer.lost" || !got.Time.Equal(now) {
		t.Errorf("%s %v", b, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", fi.Mode())
	}
	if err := w.Sync(nil, nil); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(path) //nolint:gosec // a test file
	if !strings.Contains(string(b), `"conditions":[]`) {
		t.Errorf("no empty list: %s", b)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Errorf("a temporary file was left: %v", ents)
	}
	bad := &StatusFile{Path: filepath.Join(dir, "none", "s.json"), Now: time.Now}
	if err := bad.Sync(nil, nil); err == nil {
		t.Error("a directory that is not there was written to")
	}
}

func TestAServiceThatIsNotSetUpIsRefused(t *testing.T) {
	for name, mut := range map[string]func(*Service){
		"no node":    func(s *Service) { s.Node = nil },
		"no runner":  func(s *Service) { s.Runner = nil },
		"tick small": func(s *Service) { s.Tick = time.Millisecond },
		"tick big":   func(s *Service) { s.Tick = time.Minute },
		"no log":     func(s *Service) { s.Logf = nil },
		"tick zero":  func(s *Service) { s.Tick = 0 },
		"tick over":  func(s *Service) { s.Tick = 11 * time.Second },
	} {
		p := newLoopPair(t, true)
		mut(p.svc[0])
		if err := p.svc[0].Run(context.Background()); err == nil {
			t.Errorf("%s: ran", name)
		}
	}
	p := newLoopPair(t, true)
	p.svc[0].Tick = 10 * time.Millisecond // the smallest is fine
	p.start(t, 0)
	within(t, "active", func() bool { return p.svc[0].Node.State().Role == Active })
	q := newLoopPair(t, true)
	q.svc[0].Tick = 10 * time.Second // and so is the largest
	q.start(t, 0)
	select {
	case err := <-q.done[0]:
		t.Errorf("the largest tick was refused: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestAServiceWhoseNodeCannotStartRunsNothing(t *testing.T) {
	p := newLoopPair(t, true)
	p.vip[0].releaseErr.Store(true)
	done := make(chan error, 1)
	go func() { done <- p.svc[0].Run(context.Background()) }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a node that could not release its addresses ran")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("it ran")
	}
}

func TestAHeartbeatRunnerThatStopsEndsTheServiceWithItsError(t *testing.T) {
	p := newLoopPair(t, true)
	p.svc[0].Runner.Interval = time.Millisecond
	err := p.svc[0].Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "heartbeats stopped") {
		t.Errorf("%v", err)
	}
}

func TestTheStopHookHasAContextOfItsOwn(t *testing.T) {
	p := newLoopPair(t, true)
	p.start(t, 0)
	within(t, "active", func() bool { return p.vip[0].held.Load() })
	p.cancel[0]()
	for range p.done[0] {
	}
	if p.vip[0].ctxAtClose.Load() {
		t.Error("the addresses were released on a context that was already done")
	}
}

func TestAStopThatCannotReleaseIsReportedAndRetried(t *testing.T) {
	p := newLoopPair(t, true)
	p.start(t, 0)
	within(t, "active", func() bool { return p.vip[0].held.Load() })
	p.vip[0].releaseErr.Store(true)
	p.cancel[0]()
	var err error
	for e := range p.done[0] {
		err = e
	}
	if err == nil {
		t.Error("a stop that left the addresses on said nothing")
	}
	if s := p.svc[0].Node.State(); s.Role != Active || s.Ready {
		t.Errorf("%v", s)
	}
}

// A planned stop of the active node is a hand-over: the addresses are released, the heartbeats go on saying so for a moment, and the peer takes over without a fence.
func TestAPlannedStopOfTheActiveNodeHandsOverWithoutAFence(t *testing.T) {
	p := newLoopPair(t, true)
	p.start(t, 0)
	p.start(t, 1)
	within(t, "a pair", func() bool { return p.svc[0].Node.State().Role == Active && p.svc[1].Node.State().Role == Standby })
	within(t, "node 2 to have heard node 1", func() bool { return p.svc[1].Node.Peers.Peer(time.Now()).Term == 1 })
	p.cancel[0]()
	var err error
	for e := range p.done[0] {
		err = e
	}
	if err != nil {
		t.Errorf("a planned stop is not an error: %v", err)
	}
	if s := p.svc[0].Node.State(); s.Role != Standby || !s.HandedOver || p.vip[0].held.Load() {
		t.Errorf("%v held=%v", s, p.vip[0].held.Load())
	}
	within(t, "node 2 active", func() bool { return p.svc[1].Node.State().Role == Active && p.vip[1].held.Load() })
	if p.fenced[0].Load()+p.fenced[1].Load() != 0 {
		t.Error("a planned stop was fenced")
	}
}

func TestAPlannedStopOfAStandbyDoesNotDisturbTheActiveNode(t *testing.T) {
	p := newLoopPair(t, true)
	p.start(t, 0)
	p.start(t, 1)
	within(t, "a pair", func() bool { return p.svc[0].Node.State().Role == Active && p.svc[1].Node.State().Role == Standby })
	p.cancel[1]()
	for range p.done[1] {
	}
	time.Sleep(time.Second)
	if p.svc[0].Node.State().Role != Active || !p.vip[0].held.Load() {
		t.Error("the active node was disturbed")
	}
	if s := p.svc[1].Node.State(); s.HandedOver {
		t.Errorf("a standby said it handed over: %v", s)
	}
}

func TestAStopThatCannotReleaseKeepsTheNodeActiveAndSaysSo(t *testing.T) {
	p := newLoopPair(t, true)
	p.start(t, 0)
	within(t, "active", func() bool { return p.vip[0].held.Load() })
	p.vip[0].releaseErr.Store(true)
	p.cancel[0]()
	var err error
	for e := range p.done[0] {
		err = e
	}
	if err == nil {
		t.Error("a stop that left the addresses on said nothing")
	}
	if s := p.svc[0].Node.State(); s.Role != Active || s.HandedOver {
		t.Errorf("%v: the addresses are still held, so the node does not say it handed over", s)
	}
}

// The stop of a service whose step is busy (a slow gateway probe) is quick and is not an error.
func TestACancelWhileAStepIsBusyIsACleanQuickStop(t *testing.T) {
	for i := 0; i < 5; i++ {
		p := newLoopPair(t, true)
		block, entered := make(chan struct{}), make(chan struct{}, 1)
		p.probe[0] = func(context.Context) bool {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-block
			return true
		}
		p.start(t, 0)
		<-entered
		start := time.Now()
		p.cancel[0]()
		time.Sleep(200 * time.Millisecond)
		close(block)
		var err error
		for e := range p.done[0] {
			err = e
		}
		if err != nil || time.Since(start) > 3*time.Second {
			t.Fatalf("round %d: %v after %v", i, err, time.Since(start))
		}
	}
}

func TestNoStepRunsOnACancelledService(t *testing.T) {
	p := newLoopPair(t, true)
	var calls atomic.Int32
	p.probe[0] = func(context.Context) bool { calls.Add(1); return true }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := p.svc[0].Run(ctx); err != nil {
		t.Errorf("%v", err)
	}
	if calls.Load() != 0 {
		t.Errorf("%d probes after the cancel", calls.Load())
	}
}

func TestTheLogHasOneLineForAnErrorWhateverItContains(t *testing.T) {
	var lines []string
	l := &rateLog{logf: func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }, now: time.Now}
	l.err(errors.New("first\nsecond\x1b[31m\r\nthird"))
	if len(lines) != 1 || strings.ContainsAny(lines[0], "\n\r\x1b") {
		t.Errorf("%q", lines)
	}
}

func TestTwoErrorsThatAlternateAreEachLoggedOncePerMinute(t *testing.T) {
	n := 0
	now := time.Unix(0, 0)
	l := &rateLog{logf: func(string, ...any) { n++ }, now: func() time.Time { return now }}
	for i := 0; i < 10; i++ {
		l.err(errors.New("a"))
		l.err(errors.New("b"))
	}
	if n != 2 {
		t.Errorf("%d lines", n)
	}
	now = now.Add(2 * time.Minute)
	l.err(errors.New("a"))
	if n != 3 {
		t.Errorf("%d lines", n)
	}
}

func TestTheStatusFileIsWrittenWhenItChangesAndRefreshedNowAndThen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "status.json")
	now := time.Unix(1700000000, 0)
	w := &StatusFile{Path: path}
	w.Now = func() time.Time { return now }
	c := []alarm.Condition{{ID: "ha.peer.lost", Key: "ha", Detail: "x"}}
	if err := w.Sync(nil, c); err != nil {
		t.Fatal(err)
	}
	first, _ := os.Stat(path)
	now = now.Add(time.Second)
	if err := w.Sync(nil, c); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.Stat(path); !os.SameFile(first, again) {
		t.Error("an unchanged status was written again at once")
	}
	now = now.Add(statusRefresh)
	_ = w.Sync(nil, c)
	if later, _ := os.Stat(path); os.SameFile(first, later) {
		t.Error("an old status was not refreshed")
	}
	f2, _ := os.Stat(path)
	_ = w.Sync(nil, nil)
	if changed, _ := os.Stat(path); os.SameFile(f2, changed) {
		t.Error("a change was not written")
	}
	nilNow := &StatusFile{Path: filepath.Join(dir, "n.json")}
	if err := nilNow.Sync(nil, nil); err != nil {
		t.Errorf("a status file with no clock panicked or failed: %v", err)
	}
}

func TestTheStatusFileDirectoryIsChecked(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // a test directory
		t.Fatal(err)
	}
	w := &StatusFile{Path: filepath.Join(dir, "s.json")}
	if err := w.Check(); err != nil {
		t.Errorf("a safe directory: %v", err)
	}
	for _, mode := range []os.FileMode{0o775, 0o757, 0o777} {
		if err := os.Chmod(dir, mode); err != nil { //nolint:gosec // a test directory
			t.Fatal(err)
		}
		if err := w.Check(); err == nil {
			t.Errorf("mode %v accepted", mode)
		}
	}
	if err := (&StatusFile{Path: filepath.Join(dir, "none", "s.json")}).Check(); err == nil {
		t.Error("a missing directory")
	}
	link := filepath.Join(t.TempDir(), "l")
	_ = os.Symlink(dir, link)
	_ = os.Chmod(dir, 0o755) //nolint:gosec // a test directory
	if err := (&StatusFile{Path: filepath.Join(link, "s.json")}).Check(); err == nil {
		t.Error("a link was followed")
	}
}

func TestAFenceThatFailedIsLoggedThroughTheServiceLog(t *testing.T) {
	p := newLoopPair(t, false)
	var mu sync.Mutex
	var lines []string
	p.svc[1].Logf = func(f string, a ...any) {
		mu.Lock()
		lines = append(lines, fmt.Sprintf(f, a...))
		mu.Unlock()
	}
	p.start(t, 0)
	p.start(t, 1)
	within(t, "a pair", func() bool { return p.svc[0].Node.State().Role == Active && p.svc[1].Node.State().Role == Standby })
	p.crash(0)
	within(t, "the fence line", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, l := range lines {
			if strings.Contains(l, "the fence of node 1 failed") {
				return true
			}
		}
		return false
	})
}

func TestAHeartbeatRunnerThatCannotRunEndsTheServiceAtOnce(t *testing.T) {
	p := newLoopPair(t, true)
	p.svc[0].Runner.Interval = time.Millisecond
	start := time.Now()
	if err := p.svc[0].Run(context.Background()); err == nil || time.Since(start) > 2*time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
}

func TestACleanStopLogsNoError(t *testing.T) {
	p := newLoopPair(t, true)
	var mu sync.Mutex
	var lines []string
	p.svc[0].Logf = func(f string, a ...any) {
		mu.Lock()
		lines = append(lines, fmt.Sprintf(f, a...))
		mu.Unlock()
	}
	block := make(chan struct{})
	p.probe[0] = func(context.Context) bool { <-block; return true }
	p.start(t, 0)
	time.Sleep(100 * time.Millisecond)
	p.cancel[0]()
	time.Sleep(50 * time.Millisecond)
	close(block)
	for range p.done[0] {
	}
	mu.Lock()
	defer mu.Unlock()
	if len(lines) != 0 {
		t.Errorf("%q", lines)
	}
	if p.svc[0].Runner.running.Load() {
		t.Error("the heartbeats were left running")
	}
}

func TestAStandbyStopsAtOnceWithoutTheLingerOfAHandOver(t *testing.T) {
	p := newLoopPair(t, true)
	for i := range p.svc {
		p.svc[i].Tick = 500 * time.Millisecond // a hand-over lingers a tick and two intervals
	}
	p.start(t, 0)
	p.start(t, 1)
	within(t, "a pair", func() bool { return p.svc[0].Node.State().Role == Active && p.svc[1].Node.State().Role == Standby })
	start := time.Now()
	p.cancel[1]()
	for range p.done[1] {
	}
	if d := time.Since(start); d > 300*time.Millisecond {
		t.Errorf("a standby took %v to stop", d)
	}
}

func TestALongErrorIsCutAndTheListOfErrorsIsBounded(t *testing.T) {
	var lines []string
	l := &rateLog{logf: func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }, now: time.Now}
	l.err(errors.New(strings.Repeat("x", 5000)))
	if len(lines) != 1 || len(lines[0]) > 340 {
		t.Errorf("%d bytes", len(lines[0]))
	}
	for i := 0; i < 100; i++ {
		l.err(fmt.Errorf("e%d", i))
	}
	if len(l.seen) > maxSeenErrors {
		t.Errorf("%d kept", len(l.seen))
	}
}

func TestTheStatusFileDirectoryMustBeADirectory(t *testing.T) {
	f := filepath.Join(t.TempDir(), "afile")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (&StatusFile{Path: filepath.Join(f, "s.json")}).Check(); err == nil {
		t.Error("a file was taken for the directory")
	}
}

// A node that is stopped waits for its peer to say it is active: a peer that is slow to look at the hand-over has still seen it.
func TestAStoppedActiveNodeLingersUntilThePeerIsActive(t *testing.T) {
	p := newLoopPair(t, true)
	slow := atomic.Bool{}
	p.probe[1] = func(context.Context) bool {
		if slow.Load() {
			time.Sleep(400 * time.Millisecond) // longer than the shortest linger
		}
		return true
	}
	p.start(t, 0)
	p.start(t, 1)
	within(t, "a pair", func() bool { return p.svc[0].Node.State().Role == Active && p.svc[1].Node.State().Role == Standby })
	within(t, "node 2 to have heard node 1", func() bool { return p.svc[1].Node.Peers.Peer(time.Now()).Term == 1 })
	slow.Store(true)
	time.Sleep(50 * time.Millisecond)
	p.cancel[0]()
	for range p.done[0] {
	}
	if p.svc[1].Node.State().Role != Active {
		t.Error("the node returned before its peer had taken over")
	}
	if p.fenced[1].Load() != 0 {
		t.Error("fenced")
	}
}

func TestTheStatusFileIsWrittenWhenTheClockStepsBack(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "status.json")
	now := time.Unix(1700000000, 0)
	w := &StatusFile{Path: path, Now: func() time.Time { return now }}
	_ = w.Sync(nil, nil)
	first, _ := os.Stat(path)
	now = now.Add(-time.Hour)
	_ = w.Sync(nil, nil)
	if again, _ := os.Stat(path); os.SameFile(first, again) {
		t.Error("a clock that stepped back left the old time in the file")
	}
}

// A service whose heartbeat runner ends under it stops the probe of the peer's database too, and returns.
func TestAServiceWithAProbeReturnsWhenItsRunnerEnds(t *testing.T) {
	p := newLoopPair(t, true)
	p.svc[0].Runner.Interval = time.Millisecond
	p.svc[0].Sessions = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	done := make(chan error, 1)
	go func() { done <- p.svc[0].Run(context.Background()) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "heartbeats stopped") {
			t.Errorf("%v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the service did not return")
	}
}
