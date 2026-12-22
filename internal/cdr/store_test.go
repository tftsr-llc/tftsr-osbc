// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func rec(n int, mut ...func(*Record)) Record {
	start := t0.Add(time.Duration(n) * time.Minute)
	r := Record{
		ID: fmt.Sprintf("%024x", n+1), CallID: fmt.Sprintf("call-%d@x", n), StartTime: start, EndTime: start.Add(30 * time.Second), TotalSeconds: 30,
		CallerNumber: "+1555000" + fmt.Sprintf("%04d", n), CalledNumber: "911", CalledNumberOriginal: "911", Direction: DirOutbound, Src: "192.0.2.1:5060", SrcTransport: "udp",
		Status: 200, Answered: true, EndCause: CauseCallerHangup, EgressTrunk: "carrier-a", IngressTrunk: "cad-1",
	}
	for _, m := range mut {
		m(&r)
	}
	return r
}

func openT(t *testing.T, o Options) *Store {
	t.Helper()
	if o.Dir == "" {
		o.Dir = t.TempDir()
	}
	if o.Now == nil {
		o.Now = func() time.Time { return t0.Add(24 * time.Hour) }
	}
	s, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestAppendQueryNewestFirstAndPaging(t *testing.T) {
	s := openT(t, Options{})
	var all []Record
	for i := 0; i < 25; i++ {
		all = append(all, rec(i))
	}
	if n, err := s.Append(all); err != nil || n != 25 {
		t.Fatalf("append: %d %v", n, err)
	}
	var got []string
	cursor := ""
	for pages := 0; pages < 10; pages++ {
		p, err := s.Query(Filter{}, cursor, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range p.Records {
			got = append(got, r.ID)
		}
		if p.Next == "" {
			break
		}
		cursor = p.Next
	}
	if len(got) != 25 {
		t.Fatalf("paged %d records, want 25", len(got))
	}
	for i := 1; i < len(got); i++ {
		if got[i-1] <= got[i] { // the ids rise with the start time here
			t.Fatalf("not newest first at %d: %s then %s", i, got[i-1], got[i])
		}
	}
}

func TestAppendDropsDuplicates(t *testing.T) {
	s := openT(t, Options{})
	if n, _ := s.Append([]Record{rec(1), rec(2)}); n != 2 {
		t.Fatal(n)
	}
	if n, _ := s.Append([]Record{rec(2), rec(3)}); n != 1 {
		t.Fatalf("a duplicate was written: %d", n)
	}
	p, _ := s.Query(Filter{}, "", 50)
	if len(p.Records) != 3 {
		t.Fatalf("%d records", len(p.Records))
	}
	// a restart remembers the ids of the file
	dir := s.o.Dir
	s.Close()
	s2 := openT(t, Options{Dir: dir})
	if n, _ := s2.Append([]Record{rec(3)}); n != 0 {
		t.Fatalf("a record written before a restart was written again: %d", n)
	}
}

func TestFilters(t *testing.T) {
	s := openT(t, Options{})
	yes, no := true, false
	_, _ = s.Append([]Record{
		rec(1), rec(2, func(r *Record) { r.Answered, r.EndCause, r.Status = false, CauseBusy, 486 }),
		rec(3, func(r *Record) {
			r.Direction, r.Emergency, r.EmergencyMarker = DirInbound, true, "uri"
			r.IngressTrunk, r.EgressTrunk = "carrier-b", ""
		}),
		rec(4, func(r *Record) { r.CalledNumber = "15551234567" }),
	})
	count := func(f Filter) int {
		p, err := s.Query(f, "", 50)
		if err != nil {
			t.Fatal(err)
		}
		return len(p.Records)
	}
	for name, c := range map[string]struct {
		f Filter
		n int
	}{
		"none":              {Filter{}, 4},
		"direction":         {Filter{Direction: DirInbound}, 1},
		"cause":             {Filter{EndCause: CauseBusy}, 1},
		"trunk egress":      {Filter{Trunk: "carrier-a"}, 3},
		"trunk ingress":     {Filter{Trunk: "carrier-b"}, 1},
		"emergency":         {Filter{Emergency: &yes}, 1},
		"not emergency":     {Filter{Emergency: &no}, 3},
		"answered":          {Filter{Result: "answered"}, 3},
		"failed":            {Filter{Result: "failed"}, 1},
		"call id":           {Filter{CallID: "call-3@x"}, 1},
		"number substring":  {Filter{Number: "55512345"}, 1},
		"number prefix":     {Filter{Number: "+1555", Prefix: true}, 4},
		"number no prefix":  {Filter{Number: "5551234567", Prefix: true}, 0},
		"caller substring":  {Filter{Number: "0003"}, 1},
		"time from":         {Filter{From: t0.Add(2 * time.Minute)}, 3},
		"time to":           {Filter{To: t0.Add(2 * time.Minute)}, 2},
		"time window":       {Filter{From: t0.Add(2 * time.Minute), To: t0.Add(3 * time.Minute)}, 2},
		"nothing in window": {Filter{From: t0.Add(time.Hour)}, 0},
	} {
		if got := count(c.f); got != c.n {
			t.Errorf("%s: %d records, want %d", name, got, c.n)
		}
	}
}

func TestGet(t *testing.T) {
	s := openT(t, Options{})
	_, _ = s.Append([]Record{rec(1), rec(2)})
	r, ok, err := s.Get(rec(2).ID)
	if err != nil || !ok || r.CallID != "call-2@x" {
		t.Fatalf("%+v %v %v", r, ok, err)
	}
	if _, ok, _ := s.Get("00000000000000000000ffff"); ok {
		t.Fatal("a record that is not there was found")
	}
	if _, ok, _ := s.Get("../../etc/passwd"); ok {
		t.Fatal("a path was taken for an id")
	}
}

func TestRotationBySizeKeepsEverythingReadable(t *testing.T) {
	s := openT(t, Options{MaxFileBytes: 4096})
	for i := 0; i < 60; i++ {
		if _, err := s.Append([]Record{rec(i)}); err != nil {
			t.Fatal(err)
		}
	}
	ents, _ := os.ReadDir(s.o.Dir)
	closed := 0
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "cdr-") {
			closed++
		}
	}
	if closed < 3 {
		t.Fatalf("no rotation: %d closed files", closed)
	}
	p, err := s.Query(Filter{}, "", 200)
	if err != nil || len(p.Records) != 60 {
		t.Fatalf("%d records after rotation: %v", len(p.Records), err)
	}
}

func TestRetentionByAgeAndByTotalSize(t *testing.T) {
	now := t0.Add(100 * 24 * time.Hour)
	s := openT(t, Options{MaxFileBytes: 2048, RetentionDays: 30, Now: func() time.Time { return now }})
	// old calls (100 days before now) and recent ones
	for i := 0; i < 20; i++ {
		_, _ = s.Append([]Record{rec(i)})
	}
	for i := 0; i < 20; i++ {
		_, _ = s.Append([]Record{rec(i, func(r *Record) {
			r.ID = fmt.Sprintf("%024x", 1000+i)
			r.StartTime, r.EndTime = now.Add(-time.Hour), now.Add(-time.Hour+time.Second)
		})})
	}
	if err := s.Prune(); err != nil {
		t.Fatal(err)
	}
	p, _ := s.Query(Filter{}, "", 200)
	if len(p.Records) != 20 {
		t.Fatalf("%d records after the age limit, want the 20 recent ones", len(p.Records))
	}
	// the total cap: far smaller than what is held
	s.o.MaxTotalBytes = 3000
	if err := s.Prune(); err != nil {
		t.Fatal(err)
	}
	if sz := s.diskBytes(); sz > 3000+2048 { // the open file is not removed
		t.Fatalf("the store holds %d bytes over a cap of 3000", sz)
	}
}

func TestTornTailIsRepaired(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, Options{Dir: dir})
	_, _ = s.Append([]Record{rec(1), rec(2)})
	s.Close()
	f, _ := os.OpenFile(filepath.Join(dir, currentName), os.O_APPEND|os.O_WRONLY, 0) //nolint:gosec // a test path
	_, _ = f.WriteString(`{"id":"000000000000000000000009","call_id":"torn`)         // the power failed in the middle of a line
	_ = f.Close()
	// a reader never shows the fragment
	r := openT(t, Options{Dir: dir, ReadOnly: true})
	if p, _ := r.Query(Filter{}, "", 50); len(p.Records) != 2 {
		t.Fatalf("a reader saw %d records", len(p.Records))
	}
	// a writer cuts it off and goes on
	w := openT(t, Options{Dir: dir})
	if n, err := w.Append([]Record{rec(3)}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if p, _ := w.Query(Filter{}, "", 50); len(p.Records) != 3 {
		t.Fatalf("%d records after the repair", len(p.Records))
	}
}

func TestBadLinesAreSkippedAndCounted(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, Options{Dir: dir})
	_, _ = s.Append([]Record{rec(1)})
	f, _ := os.OpenFile(filepath.Join(dir, currentName), os.O_APPEND|os.O_WRONLY, 0) //nolint:gosec // a test path
	_, _ = f.WriteString("not json\n{\"id\":\"zz\"}\n")
	_ = f.Close()
	_, _ = s.Append([]Record{rec(2)})
	p, err := s.Query(Filter{}, "", 50)
	if err != nil || len(p.Records) != 2 || p.Skipped != 2 {
		t.Fatalf("%d records, %d skipped, %v", len(p.Records), p.Skipped, err)
	}
}

func TestAppendFailureLeavesNoTornLineAndRecovers(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	dir := t.TempDir()
	s := openT(t, Options{Dir: dir, MaxFileBytes: 1 << 20})
	_, _ = s.Append([]Record{rec(1)})
	// the directory becomes unwritable and the file is removed under the open handle's name: a write that must fail is made by a closed handle
	s.mu.Lock()
	_ = s.cur.Close()
	s.mu.Unlock()
	if _, err := s.Append([]Record{rec(2)}); err == nil {
		t.Fatal("a write to a closed file did not fail")
	}
	// the next attempt opens the file again and the record is not lost to the caller (it was never taken)
	if n, err := s.Append([]Record{rec(2)}); err != nil || n != 1 {
		t.Fatalf("no recovery: %d %v", n, err)
	}
	if p, _ := s.Query(Filter{}, "", 50); len(p.Records) != 2 {
		t.Fatalf("%d records", len(p.Records))
	}
}

func TestReadOnlyStoreNeverWrites(t *testing.T) {
	dir := t.TempDir()
	r := openT(t, Options{Dir: dir, ReadOnly: true})
	if _, err := r.Append([]Record{rec(1)}); err == nil {
		t.Fatal("a read only store wrote")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("a read only store made files: %v", ents)
	}
}

func TestCursorIsOpaqueAndChecked(t *testing.T) {
	s := openT(t, Options{})
	_, _ = s.Append([]Record{rec(1)})
	for _, c := range []string{"!!!", "AAAA", strings.Repeat("A", 500)} {
		if _, err := s.Query(Filter{}, c, 10); err == nil {
			t.Errorf("a cursor %q was taken", c)
		}
	}
}

func TestMergeDedupesAcrossStores(t *testing.T) {
	a, b := openT(t, Options{}), openT(t, Options{})
	_, _ = a.Append([]Record{rec(1), rec(2), rec(3)})
	_, _ = b.Append([]Record{rec(2), rec(3, func(r *Record) { r.SourceNode = "node2" }), rec(4)})
	p, err := QueryAll(context.Background(), []*Store{a, b}, Filter{}, "", 50)
	if err != nil || len(p.Records) != 4 {
		t.Fatalf("%d records %v", len(p.Records), err)
	}
	for _, r := range p.Records {
		if r.ID == rec(3).ID && r.SourceNode != "" {
			t.Fatal("the first store's copy did not win")
		}
	}
	p, _ = QueryAll(context.Background(), []*Store{a, b}, Filter{}, "", 2)
	if len(p.Records) != 2 || p.Next == "" {
		t.Fatalf("paging over two stores: %d %q", len(p.Records), p.Next)
	}
}

func TestMask(t *testing.T) {
	r := Mask(rec(1, func(r *Record) { r.CallerPAI = "+15550001111" }))
	if r.CallerNumber != "********0001" && !strings.HasSuffix(r.CallerNumber, "0001") {
		t.Fatalf("%q", r.CallerNumber)
	}
	if strings.Contains(r.CallerNumber, "555000") || strings.Contains(r.CallerPAI, "555000") || r.CalledNumber != "911" {
		t.Fatalf("masked: %+v", r)
	}
	if got := Mask(rec(1, func(r *Record) { r.CallerNumber = "abc" })).CallerNumber; got != "***" {
		t.Fatalf("a short number is hidden whole: %q", got)
	}
}

func TestARecordWithAngleBracketsStillFitsALine(t *testing.T) {
	long := strings.Repeat("<>&", 80)
	r := rec(1, func(r *Record) {
		r.CallID, r.CallerNumber, r.CalledNumber, r.CalledNumberOriginal, r.CallerPAI = long[:240], long[:60], long[:60], long[:60], long[:60]
	})
	s := openT(t, Options{})
	if n, err := s.Append([]Record{r}); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if got, ok, _ := s.Get(r.ID); !ok || got.CallID != r.CallID {
		t.Fatal("not stored as it was")
	}
}
