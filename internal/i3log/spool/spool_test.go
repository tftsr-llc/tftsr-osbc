// SPDX-License-Identifier: AGPL-3.0-only

package spool

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
)

func TestSubmitGoesToEveryServer(t *testing.T) {
	s := open(t, opts(t))
	for i := 0; i < 3; i++ {
		if !s.Submit(ev(t, i3log.CallStart, i)) {
			t.Fatal("refused")
		}
	}
	waitDepth(t, s, 3)
}

func TestModes(t *testing.T) {
	o := opts(t)
	s := open(t, o)
	s.Submit(ev(t, i3log.CallStart, 1))
	waitDepth(t, s, 1)
	_ = filepath.WalkDir(o.Dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		fi, _ := d.Info()
		want := os.FileMode(0o600)
		if d.IsDir() {
			want = 0o700
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s is %v, want %v", p, fi.Mode().Perm(), want)
		}
		return nil
	})
}

func TestOpenRefusesSymlinkedRoot(t *testing.T) {
	o := opts(t)
	real := t.TempDir()
	if err := os.Symlink(real, o.Dir); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(o); err == nil {
		t.Fatal("followed a symlink as the spool directory")
	}
}

func TestOpenRefusesLooseDirectory(t *testing.T) {
	o := opts(t)
	if err := os.Mkdir(o.Dir, 0o755); err != nil { //nolint:gosec // a deliberately loose directory
		t.Fatal(err)
	}
	if _, err := Open(o); err == nil {
		t.Fatal("accepted a 0755 spool directory")
	}
}

func TestOpenRefusesSymlinkedSegment(t *testing.T) {
	o := opts(t)
	s, _ := Open(o)
	s.Submit(ev(t, i3log.CallStart, 1))
	waitDepth(t, s, 1)
	seg := lastSegment(t, s, 0)
	_ = s.Close()
	secret := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(seg)
	if err := os.Symlink(secret, seg); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(o); err == nil {
		t.Fatal("followed a symlinked segment")
	}
	if b, _ := os.ReadFile(secret); string(b) != "x" { //nolint:gosec // test
		t.Fatal("wrote through the symlink")
	}
}

func TestOpenRefusesLooseSegment(t *testing.T) {
	o := opts(t)
	s, _ := Open(o)
	s.Submit(ev(t, i3log.CallStart, 1))
	waitDepth(t, s, 1)
	seg := lastSegment(t, s, 0)
	_ = s.Close()
	if err := os.Chmod(seg, 0o644); err != nil { //nolint:gosec // a deliberately loose file
		t.Fatal(err)
	}
	if _, err := Open(o); err == nil {
		t.Fatal("accepted a 0644 segment")
	}
}

func TestCrashRecoveryTornTailAtEveryCut(t *testing.T) {
	for cut := int64(1); cut < 200; cut += 13 { // each cut falls inside the last record
		o := opts(t)
		s, _ := Open(o)
		for i := 0; i < 5; i++ {
			s.Submit(ev(t, i3log.CallStart, i))
		}
		waitDepth(t, s, 5)
		seg := lastSegment(t, s, 0)
		_ = s.Close()
		truncateBy(t, seg, cut)
		s2, err := Open(o)
		if err != nil {
			t.Fatalf("cut %d: %v", cut, err)
		}
		if d := s2.Stats().Queues[0].Depth; d != 4 {
			t.Fatalf("cut %d: depth %d, want 4 (the torn record dropped, the earlier ones kept)", cut, d)
		}
		if s2.Stats().Queues[1].Depth != 5 {
			t.Fatalf("cut %d: the other queue lost events", cut)
		}
		for i := 0; i < 4; i++ { // earlier records are intact and in order
			it, ok := s2.queue(0).peek()
			if !ok {
				t.Fatalf("cut %d: record %d missing", cut, i)
			}
			if _, err := i3log.EventFromPayload(it.rec.Payload); err != nil {
				t.Fatalf("cut %d: record %d corrupt: %v", cut, i, err)
			}
			s2.queue(0).ack(it)
		}
		s2.Submit(ev(t, i3log.CallStart, 9)) // appending after recovery works
		_ = s2.Close()
	}
}

func TestCorruptMiddleKeepsEarlierRecords(t *testing.T) {
	o := opts(t)
	s, _ := Open(o)
	for i := 0; i < 5; i++ {
		s.Submit(ev(t, i3log.CallStart, i))
	}
	waitDepth(t, s, 5)
	seg := lastSegment(t, s, 0)
	_ = s.Close()
	b, _ := os.ReadFile(seg) //nolint:gosec // test
	b[len(b)/2] ^= 0xff
	if err := os.WriteFile(seg, b, 0o600); err != nil { //nolint:gosec // test
		t.Fatal(err)
	}
	s2, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if d := s2.Stats().Queues[0].Depth; d < 1 || d >= 5 {
		t.Fatalf("depth %d: expected the records before the damage only", d)
	}
	if s2.Stats().Drops[ReasonCorrupt] == nil {
		t.Error("the damage is not counted")
	}
}

func TestResumeAfterRestartSkipsAcknowledged(t *testing.T) {
	o := opts(t)
	s, _ := Open(o)
	for i := 0; i < 5; i++ {
		s.Submit(ev(t, i3log.CallStart, i))
	}
	waitDepth(t, s, 5)
	q := s.queue(0)
	for i := 0; i < 2; i++ {
		it, _ := q.peek()
		q.ack(it)
	}
	_ = s.Close() // persists the cursors
	s2 := open(t, o)
	if d := s2.Stats().Queues[0].Depth; d != 3 {
		t.Fatalf("depth %d, want 3", d)
	}
	if d := s2.Stats().Queues[1].Depth; d != 5 {
		t.Fatalf("other server's depth %d, want 5", d)
	}
}

func TestResumeAfterCrashRedeliversAtMostTheUnpersistedWindow(t *testing.T) {
	o := opts(t)
	s, _ := Open(o)
	for i := 0; i < 5; i++ {
		s.Submit(ev(t, i3log.CallStart, i))
	}
	waitDepth(t, s, 5)
	q := s.queue(0)
	it, _ := q.peek()
	q.ack(it)
	// no Close: the cursor was not persisted. A crash replays: more than delivered, never fewer.
	s2, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	if d := s2.Stats().Queues[0].Depth; d < 4 || d > 5 {
		t.Fatalf("depth %d", d)
	}
}

func TestOverflowDropsSIPFirstThenMedia(t *testing.T) {
	o := opts(t)
	o.Servers = o.Servers[:1]
	o.SegmentBytes = 1024
	o.MaxBytes = 12 * 1024
	s := open(t, o)
	for i := 0; i < 200; i++ { // far more SIP messages than fit
		s.Submit(ev(t, i3log.CallSignalingMessage, i))
	}
	eventually(t, "sip overflow", func() bool { return s.Stats().Overflow })
	// location, route and call events are all kept while SIP messages and media can be shed
	for i := 0; i < 20; i++ {
		s.Submit(ev(t, i3log.Route, i))
	}
	eventually(t, "routes", func() bool {
		st := s.Stats()
		return st.Queues[0].Depth > 0 && st.Drops[ReasonOverflow][i3log.CallSignalingMessage] > 0
	})
	time.Sleep(50 * time.Millisecond)
	st := s.Stats()
	if st.Drops[ReasonOverflow][i3log.Route] != 0 || st.LostCritical {
		t.Fatalf("a route event was dropped while SIP messages remained: %+v", st.Drops)
	}
	if st.Used > st.Budget {
		t.Fatalf("used %d over budget %d", st.Used, st.Budget)
	}
}

func TestOverflowShedsMediaBeforeCallEvents(t *testing.T) {
	o := opts(t)
	o.Servers = o.Servers[:1]
	o.SegmentBytes = 1024
	o.MaxBytes = 8 * 1024
	s := open(t, o)
	for i := 0; i < 100; i++ {
		s.Submit(ev(t, i3log.MediaStart, i))
	}
	eventually(t, "media overflow", func() bool { return s.Stats().Drops[ReasonOverflow][i3log.MediaStart] > 0 })
	for i := 0; i < 10; i++ {
		s.Submit(ev(t, i3log.CallStart, i))
	}
	eventually(t, "call events in", func() bool { return s.Stats().Queues[0].Depth > 0 })
	time.Sleep(50 * time.Millisecond)
	if s.Stats().Drops[ReasonOverflow][i3log.CallStart] != 0 {
		t.Fatal("a call event was dropped while media events could be shed")
	}
}

func TestOverflowOnlyDropsImportantWhenNothingElseRemains(t *testing.T) {
	o := opts(t)
	o.Servers = o.Servers[:1]
	o.SegmentBytes = 1024
	o.MaxBytes = 6 * 1024
	s := open(t, o)
	for i := 0; i < 200; i++ {
		s.Submit(ev(t, i3log.Route, i))
	}
	eventually(t, "critical", func() bool { return s.Stats().LostCritical })
	st := s.Stats()
	if st.Drops[ReasonOverflow][i3log.Route] == 0 || st.Used > st.Budget {
		t.Fatalf("%+v", st)
	}
}

func TestFreeSpaceCapsTheSpool(t *testing.T) {
	o := opts(t)
	o.Servers = o.Servers[:1]
	o.SegmentBytes = 1024
	o.MaxBytes = 1 << 30
	o.FreeReserve = 100 << 10
	o.Free = func(dir string) (uint64, error) { // a disk of reserve + 8 KiB + whatever the spool holds: free shrinks as the spool grows
		var used int64
		_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, _ error) error {
			if fi, err := d.Info(); err == nil && fi.Mode().IsRegular() {
				used += fi.Size()
			}
			return nil
		})
		return uint64(100<<10 + 8<<10 - used), nil //nolint:gosec // positive
	}
	s := open(t, o)
	for i := 0; i < 200; i++ {
		s.Submit(ev(t, i3log.CallSignalingMessage, i))
	}
	eventually(t, "overflow", func() bool { return s.Stats().Overflow })
	if st := s.Stats(); st.Budget > 9<<10 || st.Used > 9<<10 {
		t.Fatalf("budget %d used %d: the free space floor is ignored", st.Budget, st.Used)
	}
}

func TestSubmitNeverBlocksWhenTheDiskIsStuck(t *testing.T) {
	o := opts(t)
	o.IntakeSize = 4
	release := make(chan struct{})
	o.SyncHook = func() { <-release }
	s, _ := Open(o)
	t.Cleanup(func() { close(release); _ = s.Close() })
	start := time.Now()
	refused := 0
	for i := 0; i < 100; i++ {
		if !s.Submit(ev(t, i3log.CallSignalingMessage, i)) {
			refused++
		}
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("100 submits took %v with a stuck disk", el)
	}
	if refused == 0 || s.Stats().Drops[ReasonIntake][i3log.CallSignalingMessage] == 0 {
		t.Fatalf("refused=%d, drops=%v", refused, s.Stats().Drops)
	}
}

func TestExpiredEventsAreDroppedAndCounted(t *testing.T) {
	o := opts(t)
	c := newClock()
	o.Now = c.Now
	s := open(t, o)
	for i := 0; i < 3; i++ {
		s.Submit(ev(t, i3log.CallStart, i))
	}
	waitDepth(t, s, 3)
	c.Add(2 * time.Hour)
	if _, ok := s.queue(0).peek(); ok {
		t.Fatal("an expired event was offered")
	}
	if s.Stats().Drops[ReasonExpired][i3log.CallStart] != 3 {
		t.Fatalf("%v", s.Stats().Drops)
	}
	if d := s.Stats().Queues[0].Depth; d != 0 {
		t.Fatalf("depth %d", d)
	}
}

func TestConcurrentSubmitRace(t *testing.T) {
	s := open(t, opts(t))
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				s.Submit(ev(t, i3log.CallStart, i))
				_ = s.Stats()
			}
		}()
	}
	wg.Wait()
	eventually(t, "all in", func() bool {
		st := s.Stats()
		var intake uint64
		for _, n := range st.Drops[ReasonIntake] {
			intake += n
		}
		return uint64(st.Queues[0].Depth)+intake == 400 //nolint:gosec // small
	})
}

func TestSubmitAfterCloseIsRefused(t *testing.T) {
	s, _ := Open(opts(t))
	_ = s.Close()
	if s.Submit(ev(t, i3log.CallStart, 1)) {
		t.Fatal("accepted after Close")
	}
}

func TestShedKeepsTheOrderOfWhatRemainsAndSurvivesRestart(t *testing.T) {
	o := opts(t)
	o.Servers = o.Servers[:1]
	o.SegmentBytes = 1024
	o.MaxBytes = 16 * 1024
	s, _ := Open(o)
	routes := 0
	for i := 0; i < 120; i++ {
		s.Submit(ev(t, i3log.CallSignalingMessage, i))
		if i%6 == 0 {
			s.Submit(ev(t, i3log.Route, i))
			routes++
		}
	}
	eventually(t, "shed", func() bool {
		st := s.Stats()
		return st.Drops[ReasonOverflow][i3log.CallSignalingMessage] > 0 && st.Intake == 0
	})
	time.Sleep(50 * time.Millisecond)
	_ = s.Close()
	s2 := open(t, o)
	var last string
	got := 0
	for {
		it, ok := s2.queue(0).peek()
		if !ok {
			break
		}
		if it.rec.Type == i3log.Route {
			got++
		}
		if id := idOf(string(it.rec.Payload)); it.rec.Type == i3log.Route {
			if last != "" && len(id) < len(last) || len(id) == len(last) && id < last {
				t.Fatalf("out of order: %s after %s", id, last)
			}
			last = id
		}
		s2.queue(0).ack(it)
	}
	if got != routes {
		t.Fatalf("%d of %d route events survived", got, routes)
	}
}

func TestSmallerSegmentSizeAtRestartKeepsExistingSegments(t *testing.T) {
	o := opts(t)
	o.Servers = o.Servers[:1]
	o.SegmentBytes = 64 << 10
	s, _ := Open(o)
	for i := 0; i < 20; i++ {
		s.Submit(ev(t, i3log.CallStart, i))
	}
	eventually(t, "20", func() bool { return s.Stats().Queues[0].Depth == 20 })
	_ = s.Close()
	o.SegmentBytes = 256 // spool_max_mb was lowered
	s2 := open(t, o)
	if d := s2.Stats().Queues[0].Depth; d != 20 {
		t.Fatalf("depth %d, want 20: a segment larger than the new size was cut", d)
	}
}

// The disk stands still for the whole flood: how fast the machine that runs the test writes does not matter. The events to keep have a queue of their own, so
// as many as it holds are taken however many SIP messages were shed before them.
func TestIntakeFloodOfSIPDoesNotDropCriticalEvents(t *testing.T) {
	o := opts(t)
	o.IntakeSize = 64
	o.SubmitWait = time.Millisecond
	release := make(chan struct{})
	o.SyncHook = func() { <-release }
	s, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { close(release); _ = s.Close() })
	const keep = 60 // fewer than the queue holds
	crit := 0
	for i := 0; i < 20*keep; i++ {
		s.Submit(ev(t, i3log.CallSignalingMessage, i))
		if i%20 == 19 && s.Submit(ev(t, i3log.CallStart, i)) {
			crit++
		}
	}
	st := s.Stats()
	if crit != keep || st.LostCritical || st.Drops[ReasonIntake][i3log.CallStart] != 0 {
		t.Fatalf("critical events lost at the intake: accepted %d of %d, drops %v", crit, keep, st.Drops)
	}
	if st.Drops[ReasonIntake][i3log.CallSignalingMessage] == 0 {
		t.Fatal("the flood was not shed")
	}
}

func TestIntakeHasAByteBudget(t *testing.T) {
	o := opts(t)
	o.IntakeSize = 4096
	o.IntakeMaxBytes = 4096
	release := make(chan struct{})
	o.SyncHook = func() { <-release }
	s, _ := Open(o)
	t.Cleanup(func() { close(release); _ = s.Close() })
	for i := 0; i < 200; i++ {
		s.Submit(ev(t, i3log.CallStart, i))
	}
	st := s.Stats()
	if st.Drops[ReasonIntake][i3log.CallStart] == 0 || st.IntakeBytes > 4096+1024 {
		t.Fatalf("intake bytes %d, drops %v", st.IntakeBytes, st.Drops)
	}
}

func TestQuarantineExpiresAndCounts(t *testing.T) {
	o := opts(t)
	c := newClock()
	o.Now = c.Now
	s := open(t, o)
	dir := filepath.Join(o.Dir, quarantineDir, "srv-x")
	if err := ensureDir(filepath.Dir(dir)); err != nil {
		t.Fatal(err)
	}
	if err := ensureDir(dir); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "00000000000000000001-000001.json")
	if err := os.WriteFile(f, []byte(`{"x":1}`), 0o600); err != nil { //nolint:gosec // test
		t.Fatal(err)
	}
	s.maintain()
	if s.Stats().QuarantineBytes == 0 {
		t.Fatal("quarantine is not counted")
	}
	c.Add(2 * time.Hour)
	if err := os.Chtimes(f, c.Now().Add(-90*time.Minute), c.Now().Add(-90*time.Minute)); err != nil {
		t.Fatal(err)
	}
	s.maintain()
	if _, err := os.Stat(f); err == nil {
		t.Fatal("a quarantined event outlived max_age")
	}
	if s.Stats().QuarantineBytes != 0 {
		t.Fatal("still counted")
	}
}

func TestFolderOfARemovedServerIsReportedAndAged(t *testing.T) {
	o := opts(t)
	if err := ensureDir(o.Dir); err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(o.Dir, "srv-0123456789ab")
	if err := ensureDir(orphan); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orphan, "0000000000000001.seg"), []byte("x"), 0o600); err != nil { //nolint:gosec // test
		t.Fatal(err)
	}
	c := newClock()
	o.Now = c.Now
	s := open(t, o)
	if got := s.Stats().Orphans; len(got) != 1 || got[0] != "srv-0123456789ab" {
		t.Fatalf("orphans %v", got)
	}
	c.Add(2 * time.Hour)
	old := c.Now().Add(-90 * time.Minute)
	if err := os.Chtimes(filepath.Join(orphan, "0000000000000001.seg"), old, old); err != nil {
		t.Fatal(err)
	}
	s.maintain()
	if _, err := os.Stat(orphan); err == nil {
		t.Fatal("an old folder of a removed server was kept")
	}
	if len(s.Stats().Orphans) != 0 {
		t.Fatal("still reported")
	}
}

func TestSubmitRacingCloseNeverStrandsAnAcceptedEvent(t *testing.T) {
	o := opts(t)
	o.Servers = o.Servers[:1]
	s, _ := Open(o)
	var accepted atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				if s.Submit(ev(t, i3log.CallStart, i)) {
					accepted.Add(1)
				}
			}
		}()
	}
	time.Sleep(2 * time.Millisecond)
	_ = s.Close()
	wg.Wait()
	s2 := open(t, o)
	if d := int64(s2.Stats().Queues[0].Depth); d != accepted.Load() {
		t.Fatalf("accepted %d, spooled %d", accepted.Load(), d)
	}
}
