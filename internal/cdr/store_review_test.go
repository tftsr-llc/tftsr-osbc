// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func fill(t *testing.T, s *Store, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := s.Append([]Record{rec(i)}); err != nil {
			t.Fatal(err)
		}
	}
}

func closedFiles(t *testing.T, dir string) int {
	t.Helper()
	ents, _ := os.ReadDir(dir)
	n := 0
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "cdr-") {
			n++
		}
	}
	return n
}

// M4: at most MaxReaders readers at once; the others are told the store is busy at once.
func TestOnlyMaxReadersAtOnceAndTheOthersAreToldBusy(t *testing.T) {
	s := openT(t, Options{})
	fill(t, s, 3)
	for i := 0; i < MaxReaders; i++ {
		readers <- struct{}{}
	}
	defer func() {
		for i := 0; i < MaxReaders; i++ {
			<-readers
		}
	}()
	ctx := context.Background()
	if _, err := QueryAll(ctx, []*Store{s}, Filter{}, "", 10); !errors.Is(err, ErrBusy) {
		t.Errorf("a page: %v", err)
	}
	if _, _, err := GetAll(ctx, []*Store{s}, rec(1).ID); !errors.Is(err, ErrBusy) {
		t.Errorf("a record: %v", err)
	}
	if err := Export(ctx, []*Store{s}, Filter{}, 10, func(Record) error { return nil }); !errors.Is(err, ErrBusy) {
		t.Errorf("an export: %v", err)
	}
	<-readers
	defer func() { readers <- struct{}{} }()
	if _, err := QueryAll(ctx, []*Store{s}, Filter{}, "", 10); err != nil {
		t.Errorf("with a place free: %v", err)
	}
}

func TestAReadStopsWhenItsRequestIsCancelledAndTheSlotIsGivenBack(t *testing.T) {
	s := openT(t, Options{})
	fill(t, s, 30)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := QueryAll(ctx, []*Store{s}, Filter{}, "", 10); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
	if _, _, err := GetAll(ctx, []*Store{s}, "ffffffffffffffffffffffff"); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
	if len(readers) != 0 {
		t.Fatalf("%d places are still held", len(readers))
	}
}

func TestAReadHasADeadline(t *testing.T) {
	if ReadDeadline <= 0 || ReadDeadline > time.Minute {
		t.Fatalf("the deadline of a read is %s", ReadDeadline)
	}
}

func TestAnIdNotThereIsFoundNewestFirstAndAHitStopsTheSearch(t *testing.T) {
	s := openT(t, Options{MaxFileBytes: 4096})
	fill(t, s, 40)
	before := scans.Load()
	r, ok, err := s.Get(rec(39).ID)
	if err != nil || !ok || r.ID != rec(39).ID {
		t.Fatalf("%v %v", ok, err)
	}
	if n := scans.Load() - before; n != 1 {
		t.Fatalf("the newest record was looked for in %d files", n)
	}
}

func TestAnExportIsMadeInOnePassOfTheFiles(t *testing.T) {
	s := openT(t, Options{MaxFileBytes: 4096})
	fill(t, s, 450)
	files := int64(closedFiles(t, s.o.Dir) + 1)
	before := scans.Load()
	var got []Record
	if err := Export(context.Background(), []*Store{s}, Filter{}, 450, func(r Record) error { got = append(got, r); return nil }); err != nil {
		t.Fatal(err)
	}
	if n := scans.Load() - before; n > files {
		t.Fatalf("%d files read for %d files", n, files)
	}
	if len(got) != 450 {
		t.Fatalf("%d rows", len(got))
	}
	for i := 1; i < len(got); i++ {
		if !newer(got[i-1], got[i]) {
			t.Fatalf("not newest first at %d", i)
		}
	}
	// the cap holds, and the rows are the newest
	got = nil
	if err := Export(context.Background(), []*Store{s}, Filter{}, 100, func(r Record) error { got = append(got, r); return nil }); err != nil || len(got) != 100 || got[0].ID != rec(449).ID || got[99].ID != rec(350).ID {
		t.Fatalf("%d rows, first %s: %v", len(got), got[0].ID, err)
	}
}

func TestSinceStopsWhenItHasEnoughAndTheRestStartsLater(t *testing.T) {
	s := openT(t, Options{MaxFileBytes: 4096})
	fill(t, s, 40)
	before := scans.Load()
	got, err := s.Since(0, 5)
	if err != nil || len(got) != 5 || got[0].ID != rec(0).ID {
		t.Fatalf("%d %v", len(got), err)
	}
	if n := scans.Load() - before; n > 2 { // the first file, and the open one (its range is not known)
		t.Fatalf("%d files read for 5 records", n)
	}
}

// L4: a file that was swapped for a link or a pipe after the directory was listed is not read.
func TestAScanDoesNotFollowALinkOrOpenAPipe(t *testing.T) {
	s := openT(t, Options{})
	fill(t, s, 2)
	dir := t.TempDir()
	link := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(filepath.Join(s.o.Dir, currentName), link); err != nil {
		t.Fatal(err)
	}
	n := 0
	if sk, err := s.scan(fileInfo{path: link}, func(Record) bool { n++; return true }); err != nil || n != 0 || sk == 0 {
		t.Errorf("a link: read %d, skipped %d, %v", n, sk, err)
	}
	fifo := filepath.Join(dir, "pipe.jsonl")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("no pipes here")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if sk, err := s.scan(fileInfo{path: fifo}, func(Record) bool { n++; return true }); err != nil || n != 0 || sk == 0 {
			t.Errorf("a pipe: read %d, skipped %d, %v", n, sk, err)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a pipe holds the reader")
	}
}

// L5: a write that failed and could not be cut back leaves bytes that the next record must not be glued to.
func TestATornTailThatCannotBeCutIsNotGluedToTheNextRecord(t *testing.T) {
	s := openT(t, Options{})
	if _, err := s.Append([]Record{rec(1)}); err != nil {
		t.Fatal(err)
	}
	s.truncate = func(*os.File, int64) error { return errors.New("injected") }
	s.mu.Lock()
	_ = s.cur.Close() // the next write fails
	s.mu.Unlock()
	// what a write that failed half way leaves
	f, err := os.OpenFile(filepath.Join(s.o.Dir, currentName), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"id":"torn`)
	_ = f.Close()
	if _, err := s.Append([]Record{rec(2)}); err == nil {
		t.Fatal("the write to a closed file did not fail")
	}
	if n, err := s.Append([]Record{rec(3)}); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	p, _ := s.Query(Filter{}, "", 50)
	var ids []string
	for _, r := range p.Records {
		ids = append(ids, r.ID)
	}
	if len(p.Records) != 2 || p.Records[0].ID != rec(3).ID || p.Records[1].ID != rec(1).ID {
		t.Fatalf("records after the torn tail: %v", ids)
	}
	if closedFiles(t, s.o.Dir) != 1 {
		t.Fatalf("the file with the torn tail was not rotated: %d closed files", closedFiles(t, s.o.Dir))
	}
}

// M6: the open file is closed when it is a day old even when no record comes, and what is past the retention goes.
func TestPruneClosesAnOpenFileThatIsADayOldAndThenRetentionRemovesIt(t *testing.T) {
	now := t0.Add(time.Hour)
	clock := func() time.Time { return now }
	dir := t.TempDir()
	s := openT(t, Options{Dir: dir, RetentionDays: 2, Now: clock})
	if _, err := s.Append([]Record{rec(0, func(r *Record) {
		r.StartTime, r.EndTime = t0, t0.Add(time.Second)
	})}); err != nil {
		t.Fatal(err)
	}
	now = t0.Add(10 * time.Hour)
	if err := s.Prune(); err != nil || closedFiles(t, dir) != 0 {
		t.Fatalf("a young file was closed: %v", err)
	}
	now = t0.Add(26 * time.Hour)
	if err := s.Prune(); err != nil || closedFiles(t, dir) != 1 {
		t.Fatalf("%d closed files: %v", closedFiles(t, dir), err)
	}
	if st, err := os.Stat(filepath.Join(dir, currentName)); err == nil && st.Size() > 0 {
		t.Fatal("the old records are still in the open file")
	}
	now = t0.Add(4 * 24 * time.Hour)
	if err := s.Prune(); err != nil || closedFiles(t, dir) != 0 {
		t.Fatalf("past the retention: %d files: %v", closedFiles(t, dir), err)
	}
}

func TestPruneClosesTheOpenFileOfAnEarlierRunToo(t *testing.T) {
	now := t0.Add(time.Hour)
	dir := t.TempDir()
	s := openT(t, Options{Dir: dir, Now: func() time.Time { return now }})
	fill(t, s, 3)
	s.Close()
	old := t0.Add(-time.Minute)
	if err := os.Chtimes(filepath.Join(dir, currentName), old, old); err != nil {
		t.Fatal(err)
	}
	s2 := openT(t, Options{Dir: dir, Now: func() time.Time { return now.Add(30 * time.Hour) }})
	if err := s2.Prune(); err != nil || closedFiles(t, dir) != 1 {
		t.Fatalf("%d %v", closedFiles(t, dir), err)
	}
	if p, _ := s2.Query(Filter{}, "", 10); len(p.Records) != 3 {
		t.Fatalf("%d records", len(p.Records))
	}
}

func TestSetLimitsChangesWhatPruneKeeps(t *testing.T) {
	now := t0.Add(10 * 24 * time.Hour)
	s := openT(t, Options{MaxFileBytes: 2048, RetentionDays: 90, Now: func() time.Time { return now }})
	fill(t, s, 20)
	_ = s.Prune()
	if p, _ := s.Query(Filter{}, "", 200); len(p.Records) != 20 {
		t.Fatalf("%d", len(p.Records))
	}
	s.SetLimits(Options{RetentionDays: 1, MaxTotalBytes: 1 << 20, MaxFileBytes: 2048})
	if err := s.Prune(); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.Query(Filter{}, "", 200); len(p.Records) == 20 {
		t.Fatal("the new retention was not used")
	}
	_ = fmt.Sprint()
}

// L5: a page or an export (heavy) cannot take the place that a lookup keeps, and one actor has one heavy read at a time.
func TestAHeavyReadCannotTakeTheLastPlaceAndAnActorHasOne(t *testing.T) {
	s := openT(t, Options{})
	fill(t, s, 3)
	bg := context.Background()
	_, r1, err := acquire(WithActor(bg, "a"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer r1()
	if _, _, err := acquire(WithActor(bg, "a"), true); !errors.Is(err, ErrBusy) {
		t.Errorf("a second heavy read of one actor: %v", err)
	}
	if _, rel, err := acquire(WithActor(bg, "a"), false); err != nil {
		t.Errorf("a lookup of the same actor: %v", err)
	} else {
		rel()
	}
	_, r2, err := acquire(WithActor(bg, "b"), true)
	if err != nil {
		t.Fatalf("another actor's heavy read: %v", err)
	}
	defer r2()
	if _, _, err := acquire(WithActor(bg, "c"), true); !errors.Is(err, ErrBusy) {
		t.Errorf("a heavy read over MaxHeavy: %v", err)
	}
	if _, found, err := GetAll(bg, []*Store{s}, rec(1).ID); err != nil || !found {
		t.Errorf("a lookup while the heavy places are taken: %v %v", found, err)
	}
	if MaxHeavy >= MaxReaders {
		t.Fatal("no place is kept for a lookup")
	}
}

func TestTheActorOfAReadIsFreedWhenItEnds(t *testing.T) {
	s := openT(t, Options{})
	fill(t, s, 3)
	ctx := WithActor(context.Background(), "alice")
	for i := 0; i < 3; i++ {
		if _, err := QueryAll(ctx, []*Store{s}, Filter{}, "", 10); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
	}
	if ActorOf(ctx) != "alice" || ActorOf(context.Background()) != "" {
		t.Fatal("the actor is not kept in the context")
	}
}
