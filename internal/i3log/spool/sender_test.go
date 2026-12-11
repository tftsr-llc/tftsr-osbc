// SPDX-License-Identifier: AGPL-3.0-only

package spool

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
)

// fakePoster is a Logging Service: it records the order in which events arrive and answers as told.
type fakePoster struct {
	mu     sync.Mutex
	got    []string // CallIDSIP of each event delivered, in order
	script []i3log.Result
	block  chan struct{}
	calls  int
}

func (f *fakePoster) Send(ctx context.Context, e *i3log.Event) i3log.Result {
	f.mu.Lock()
	f.calls++
	var r i3log.Result
	if len(f.script) > 0 {
		r, f.script = f.script[0], f.script[1:]
	} else {
		r = i3log.Result{Disposition: i3log.Delivered, Status: 201}
	}
	blk := f.block
	f.mu.Unlock()
	if blk != nil {
		select {
		case <-blk:
		case <-ctx.Done():
			return i3log.Result{Disposition: i3log.Retry, Err: ctx.Err()}
		}
	}
	if ctx.Err() != nil {
		return i3log.Result{Disposition: i3log.Retry, Err: ctx.Err()}
	}
	if r.Disposition == i3log.Delivered {
		p, _ := e.Payload()
		f.mu.Lock()
		f.got = append(f.got, idOf(string(p)))
		f.mu.Unlock()
	}
	return r
}

func idOf(p string) string {
	i := strings.Index(p, "call-")
	j := strings.Index(p[i:], "@")
	return p[i : i+j]
}

func (f *fakePoster) delivered() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.got...)
}

func fastOpts() SenderOptions {
	return SenderOptions{MinBackoff: time.Millisecond, MaxBackoff: 8 * time.Millisecond, Rand: func() float64 { return 0.5 }, ReloadEvery: 5 * time.Millisecond}
}

func startSender(t testing.TB, s *Spool, ps ...Poster) (*Sender, func()) {
	t.Helper()
	var ts []Target
	for i, p := range ps {
		ts = append(ts, Target{Name: string(rune('a' + i)), Poster: p})
	}
	sn, err := NewSender(s, ts, fastOpts())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); sn.Run(ctx) }()
	var once sync.Once
	stop := func() { once.Do(func() { cancel(); <-done }) }
	t.Cleanup(stop)
	return sn, stop
}

func TestSenderDeliversToEveryServerInOrder(t *testing.T) {
	s := open(t, opts(t))
	a, b := &fakePoster{}, &fakePoster{}
	startSender(t, s, a, b)
	for i := 0; i < 20; i++ {
		s.Submit(ev(t, i3log.CallStart, i))
	}
	eventually(t, "both servers have all", func() bool { return len(a.delivered()) == 20 && len(b.delivered()) == 20 })
	for _, p := range []*fakePoster{a, b} {
		for i, id := range p.delivered() {
			if id != strings.Replace("call-N", "N", itoa(i), 1) {
				t.Fatalf("out of order at %d: %s", i, id)
			}
		}
	}
	waitDepth(t, s, 0)
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

func TestSenderRetriesInOrderThenRecovers(t *testing.T) {
	s := open(t, opts(t))
	down := i3log.Result{Disposition: i3log.Retry, Status: 503, Err: &i3log.StatusError{Status: 503}}
	a := &fakePoster{script: []i3log.Result{down, down, down}}
	b := &fakePoster{}
	sn, _ := startSender(t, s, a, b)
	for i := 0; i < 5; i++ {
		s.Submit(ev(t, i3log.CallStart, i))
	}
	eventually(t, "a delivered all", func() bool { return len(a.delivered()) == 5 })
	for i, id := range a.delivered() {
		if id != "call-"+itoa(i) {
			t.Fatalf("order after retry: %v", a.delivered())
		}
	}
	h := sn.Health()
	if !h[0].Up || h[0].LastSuccess.IsZero() || h[0].Retries < 3 {
		t.Fatalf("health: %+v", h[0])
	}
}

func TestSenderReportsDownServerAndKeepsTheOtherGoing(t *testing.T) {
	s := open(t, opts(t))
	down := i3log.Result{Disposition: i3log.Retry, Err: i3log.ErrUnreachable}
	var script []i3log.Result
	for i := 0; i < 10000; i++ {
		script = append(script, down)
	}
	a, b := &fakePoster{script: script}, &fakePoster{}
	sn, _ := startSender(t, s, a, b)
	for i := 0; i < 5; i++ {
		s.Submit(ev(t, i3log.CallStart, i))
	}
	eventually(t, "b has all", func() bool { return len(b.delivered()) == 5 })
	eventually(t, "a down", func() bool { return !sn.Health()[0].Up })
	h := sn.Health()
	if h[0].QueueDepth != 5 || h[0].OldestAge < 0 || h[0].LastError == "" || !h[1].Up || h[1].QueueDepth != 0 {
		t.Fatalf("%+v", h)
	}
}

func TestSenderRetryAfterIsHonoured(t *testing.T) {
	o := opts(t)
	o.Servers = o.Servers[:1]
	s := open(t, o)
	a := &fakePoster{script: []i3log.Result{{Disposition: i3log.Retry, Status: 503, RetryAfter: 200 * time.Millisecond, Err: &i3log.StatusError{Status: 503}}}}
	startSender(t, s, a)
	start := time.Now()
	s.Submit(ev(t, i3log.CallStart, 0))
	eventually(t, "delivered", func() bool { return len(a.delivered()) == 1 })
	if time.Since(start) < 150*time.Millisecond {
		t.Fatal("did not wait for Retry-After")
	}
}

func TestSenderShutdownLeavesUnsentEventsSpooled(t *testing.T) {
	o := opts(t)
	s, _ := Open(o)
	a := &fakePoster{block: make(chan struct{})} // never answers
	_, stop := startSender(t, s, a, &fakePoster{})
	for i := 0; i < 4; i++ {
		s.Submit(ev(t, i3log.CallStart, i))
	}
	eventually(t, "queued", func() bool { return s.Stats().Queues[0].Depth == 4 })
	eventually(t, "a is stuck in a send", func() bool { a.mu.Lock(); defer a.mu.Unlock(); return a.calls > 0 })
	stop()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2 := open(t, o)
	if d := s2.Stats().Queues[0].Depth; d != 4 {
		t.Fatalf("depth %d after shutdown mid-send, want 4", d)
	}
}

func TestSenderRestartDoesNotResendAcknowledged(t *testing.T) {
	o := opts(t)
	o.Servers = o.Servers[:1]
	s, _ := Open(o)
	a := &fakePoster{}
	_, stop := startSender(t, s, a)
	for i := 0; i < 6; i++ {
		s.Submit(ev(t, i3log.CallStart, i))
	}
	eventually(t, "sent", func() bool { return len(a.delivered()) == 6 })
	stop()
	_ = s.Close()
	s2 := open(t, o)
	a2 := &fakePoster{}
	startSender(t, s2, a2)
	time.Sleep(100 * time.Millisecond)
	if len(a2.delivered()) != 0 {
		t.Fatalf("resent after a clean restart: %v", a2.delivered())
	}
}

func TestSenderStuckServerNeverBlocksSubmit(t *testing.T) {
	o := opts(t)
	o.IntakeSize = 1
	s := open(t, o)
	a := &fakePoster{block: make(chan struct{})}
	startSender(t, s, a, &fakePoster{})
	// Each call may wait SubmitWait (2 ms) for room and then drops the event. The total grows with the number of drops and with how slow the
	// machine's timers are (about 8 ms a call under -race on a loaded CI runner), so a bound on the total flaked. What must hold is that no
	// single call waits on the stuck server: a Submit that really waits on the stuck server never returns, so a generous ceiling on the slowest call is enough.
	var slowest time.Duration
	for i := 0; i < 500; i++ {
		e := ev(t, i3log.CallStart, i)
		begin := time.Now()
		s.Submit(e)
		if d := time.Since(begin); d > slowest {
			slowest = d
		}
	}
	if slowest > time.Second {
		t.Fatalf("a Submit waited %v on a stuck server", slowest)
	}
}

func TestNewSenderChecksTargets(t *testing.T) {
	s := open(t, opts(t))
	if _, err := NewSender(s, []Target{{Name: "a", Poster: &fakePoster{}}}, fastOpts()); err == nil {
		t.Fatal("one target for two queues accepted")
	}
}

func TestUnreadableRecordIsQuarantinedNotRetriedForever(t *testing.T) {
	o := opts(t)
	o.Servers = o.Servers[:1]
	s := open(t, o)
	q := s.queue(0)
	if err := q.appendRaw(Record{Type: i3log.CallStart, Enqueued: time.Now(), Payload: []byte(`{"not":"an event"}`)}); err != nil {
		t.Fatal(err)
	}
	s.Submit(ev(t, i3log.CallStart, 1))
	a := &fakePoster{}
	sn, _ := startSender(t, s, a)
	eventually(t, "good event delivered behind the bad one", func() bool { return len(a.delivered()) == 1 })
	if sn.Health()[0].Quarantined != 1 {
		t.Fatalf("%+v", sn.Health()[0])
	}
}

func TestQuarantineFolderIsBoundedAndPrivate(t *testing.T) {
	o := opts(t)
	o.Servers = o.Servers[:1]
	o.QuarantineMax = 3
	s := open(t, o)
	bad := i3log.Result{Disposition: i3log.Quarantine, Status: 461, Err: &i3log.StatusError{Status: 461}}
	var script []i3log.Result
	for i := 0; i < 10; i++ {
		script = append(script, bad)
	}
	a := &fakePoster{script: script}
	sn, _ := startSender(t, s, a)
	for i := 0; i < 10; i++ {
		s.Submit(ev(t, i3log.CallStart, i))
	}
	eventually(t, "all quarantined", func() bool { return sn.Health()[0].Quarantined == 10 })
	waitDepth2(t, s)
	files, _ := filepath.Glob(filepath.Join(o.Dir, "quarantine", "*", "*"))
	if len(files) != 3 {
		t.Fatalf("%d files kept, want 3", len(files))
	}
	for _, f := range files {
		fi, _ := os.Lstat(f)
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v", f, fi.Mode().Perm())
		}
	}
	if len(a.delivered()) != 0 {
		t.Fatal("a quarantined event was delivered")
	}
	if got := sn.Health()[0].QuarantineEvicted; got != 7 {
		t.Fatalf("evicted %d, want 7", got)
	}
}

func waitDepth2(t testing.TB, s *Spool) {
	t.Helper()
	eventually(t, "queue 0 empty", func() bool { return s.Stats().Queues[0].Depth == 0 })
}

var _ = errors.New
