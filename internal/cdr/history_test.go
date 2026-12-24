// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"container/list"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func histRec(n int, end time.Time) Record {
	r := foldRec(fmt.Sprintf("%024x", n), CauseCallerHangup, true, 60)
	d := end.Sub(r.EndTime)
	a := r.AnswerTime.Add(d)
	r.StartTime, r.AnswerTime, r.EndTime = r.StartTime.Add(d), &a, end
	return r
}

// history is a store with one record a minute that end before now, in files of a few KB.
func history(t *testing.T, now time.Time, n int) *Store {
	t.Helper()
	s := openT(t, Options{Dir: t.TempDir(), MaxFileBytes: 4096, Now: func() time.Time { return now }})
	for i := n; i > 0; i-- {
		put(t, s, histRec(i, now.Add(-time.Duration(i)*time.Minute)))
	}
	return s
}

// The walk goes over the history from the newest record to the oldest, and gives the records that are asked for.
func TestTheWalkGoesFromTheNewestRecordToTheOldest(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	s := history(t, now, 100)
	w := s.Walk()
	next := 1
	for {
		marks, err := w.Next(7)
		if err != nil {
			t.Fatal(err)
		}
		if len(marks) == 0 {
			break
		}
		lack := make([]bool, len(marks))
		for i, m := range marks {
			if m.ID != fmt.Sprintf("%024x", next) || m.End != now.Add(-time.Duration(next)*time.Minute).Unix() {
				t.Fatalf("mark %d is %+v", next, m)
			}
			lack[i] = next%2 == 0
			next++
		}
		recs, err := w.Fetch(marks, lack)
		if err != nil {
			t.Fatal(err)
		}
		j := 0
		for i := range marks {
			if lack[i] {
				if j >= len(recs) || recs[j].ID != marks[i].ID {
					t.Fatalf("the records that were asked for: %v of %v", recs, marks)
				}
				j++
			}
		}
		if j != len(recs) {
			t.Errorf("%d records given, %d asked for", len(recs), j)
		}
	}
	if next != 101 {
		t.Errorf("the walk gave %d records of 100", next-1)
	}
}

// The other node says what it lacks: not what it has (in whatever file), nor what it would remove at once.
func TestAStoreSaysWhatItLacks(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	peer := openT(t, Options{Dir: t.TempDir(), MaxFileBytes: 4096, RetentionDays: 2, Now: func() time.Time { return now }})
	var marks []Mark
	for i := 60; i > 0; i-- {
		r := histRec(i, now.Add(-time.Duration(i)*time.Minute))
		if i%3 != 0 {
			if n, err := peer.AdoptPeer([]Record{r}, "node1"); err != nil || n != 1 {
				t.Fatal(n, err)
			}
		}
		marks = append(marks, Mark{ID: r.ID, End: r.EndTime.Unix()})
	}
	marks = append(marks, Mark{ID: fmt.Sprintf("%024x", 999), End: now.Add(-49 * time.Hour).Unix()})
	check := func(how string) {
		t.Helper()
		// what is remembered of the newest identifiers must not be what answers
		peer.mu.Lock()
		peer.ids, peer.order = map[string]*list.Element{}, list.New()
		peer.mu.Unlock()
		lack, err := peer.Lack(marks)
		if err != nil || len(lack) != len(marks) {
			t.Fatal(len(lack), err)
		}
		for j, i := 0, 60; i > 0; j, i = j+1, i-1 {
			if lack[j] != (i%3 == 0) {
				t.Errorf("%s: record %d: lacks %v", how, i, lack[j])
			}
		}
		if lack[60] {
			t.Errorf("%s: a record older than the retention is asked for", how)
		}
	}
	check("first")
	put(t, peer, histRec(5000, now)) // the open file has grown
	check("again")
	if _, err := peer.Lack(make([]Mark, MaxMarks+1)); err == nil {
		t.Error("a list of any length is taken")
	}
	if _, err := peer.Lack([]Mark{{ID: "x"}}); err == nil {
		t.Error("a mark with no identifier is taken")
	}
}

// A store that is as large as it may be does not ask for what it would remove to make room.
func TestAFullStoreAsksForNothingOlderThanWhatItHolds(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	peer := openT(t, Options{Dir: t.TempDir(), MaxFileBytes: 2048, MaxTotalBytes: 6000, Now: func() time.Time { return now }})
	for i := 100; i > 0; i-- {
		put(t, peer, histRec(i, now.Add(-time.Duration(i)*time.Minute)))
	}
	lack, err := peer.Lack([]Mark{{ID: fmt.Sprintf("%024x", 1000), End: now.Add(-90 * time.Minute).Unix()}, {ID: fmt.Sprintf("%024x", 1001), End: now.Add(-30 * time.Second).Unix()}})
	if err != nil || lack[0] || !lack[1] {
		t.Errorf("lacks %v, %v", lack, err)
	}
}

// The records of the past go to files of their own, one for each day: they must not live longer than the retention because they share a file with today's.
func TestOldRecordsDoNotOutliveTheRetention(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	peer := openT(t, Options{Dir: dir, RetentionDays: 30, Now: func() time.Time { return now }})
	put(t, peer, histRec(1, now))
	var old []Record
	for i := range 60 { // two a day, newest first, 30 days back
		old = append(old, histRec(100+i, now.Add(-time.Duration(i*12)*time.Hour-time.Hour)))
	}
	if n, err := peer.AdoptOld(old, "node1"); err != nil || n != 60 {
		t.Fatalf("%d taken, %v", n, err)
	}
	if n, err := peer.AdoptOld(old[:10], "node1"); err != nil || n != 0 {
		t.Errorf("%d taken twice, %v", n, err)
	}
	seen := func() int {
		n := 0
		for _, f := range peer.files() {
			_, _ = peer.scan(f, func(Record) bool { n++; return true })
		}
		return n
	}
	if n := seen(); n != 61 {
		t.Fatalf("%d records in the files, want 61", n)
	}
	p, err := peer.Query(Filter{}, "", 100)
	if err != nil || len(p.Records) != 61 || p.Records[1].SourceNode != "node1" {
		t.Fatalf("%d records found, %v", len(p.Records), err)
	}
	now = now.Add(20 * 24 * time.Hour)
	if err := peer.Prune(); err != nil {
		t.Fatal(err)
	}
	if n := seen(); n < 21 || n > 24 { // 10 days of two, and the one of the first day
		t.Errorf("%d records left after 20 days, want those of the last 10 days", n)
	}
	// what is open when the service stops is taken up again
	peer.Close()
	again := openT(t, Options{Dir: dir, RetentionDays: 30, Now: func() time.Time { return now }})
	before := len(again.files())
	if n, err := again.AdoptOld([]Record{histRec(900, now.Add(-time.Hour))}, "node1"); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if n := len(again.files()); n < before || n > before+1 {
		t.Errorf("%d files, %d before", n, before)
	}
}

// A last line cut short by a power failure is repaired in the file of the old records too.
func TestATornFileOfOldRecordsIsRepaired(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	o := Options{Dir: dir, Now: func() time.Time { return now }}
	s := openT(t, o)
	if _, err := s.AdoptOld([]Record{histRec(1, now.Add(-time.Hour))}, "node1"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	f, err := os.OpenFile(filepath.Join(dir, oldName), os.O_APPEND|os.O_WRONLY, 0) //nolint:gosec // a file of this test
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"id":"0000`)
	_ = f.Close()
	s = openT(t, o)
	if _, err := s.AdoptOld([]Record{histRec(2, now.Add(-2*time.Hour))}, "node1"); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.Query(Filter{}, "", 10); len(p.Records) != 2 || p.Skipped != 0 {
		t.Errorf("%d records, %d lines skipped", len(p.Records), p.Skipped)
	}
}

func TestMarksCrossAsBytes(t *testing.T) {
	in := []Mark{{ID: fmt.Sprintf("%024x", 77), End: 1700000000}, {ID: "ffffffffffffffffffffffff", End: 1}}
	out, err := ParseMarks(MarkBytes(in))
	if err != nil || len(out) != 2 || out[0] != in[0] || out[1] != in[1] {
		t.Fatal(out, err)
	}
	if _, err := ParseMarks(make([]byte, markSize+1)); err == nil {
		t.Error("half a mark was taken")
	}
	if _, err := ParseMarks(make([]byte, markSize*(MaxMarks+1))); err == nil {
		t.Error("too many marks were taken")
	}
	lack := []bool{true, false, false, true, false, false, false, false, true}
	got, err := ParseLack(LackBytes(lack), len(lack))
	if err != nil {
		t.Fatal(err)
	}
	for i := range lack {
		if got[i] != lack[i] {
			t.Errorf("%d", i)
		}
	}
	if _, err := ParseLack([]byte{1}, 9); err == nil {
		t.Error("an answer that is too short was taken")
	}
}

// What is past the retention is not taken as history either: a partner may send it unasked.
func TestOldRecordsPastTheRetentionAreNotTaken(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	s := openT(t, Options{RetentionDays: 30, Now: func() time.Time { return now }})
	n, err := s.AdoptOld([]Record{histRec(1, now.Add(-29*24*time.Hour)), histRec(2, now.Add(-31*24*time.Hour))}, "node1")
	if err != nil || n != 1 {
		t.Errorf("%d taken, %v", n, err)
	}
}

func TestTheMarksOfARequestAreBounded(t *testing.T) {
	s := openT(t, Options{})
	many := make([]Mark, MaxMarks+1)
	for i := range many {
		many[i] = Mark{ID: foldID, End: 1}
	}
	if _, err := s.Lack(many[1:]); err != nil {
		t.Error(err)
	}
	if _, err := s.Lack(many); err == nil {
		t.Error("more marks than a request may hold were looked at")
	}
	if _, err := ParseMarks(MarkBytes([]Mark{{ID: foldID, End: maxEpoch + 1}})); err == nil {
		t.Error("a mark after the last time a record may have was read")
	}
}

// What came from the other node is given to nobody as this node's own, and what this store has already is not written a second time as history.
func TestTheHistoryHoldsNothingTwiceAndNothingOfTheOtherNode(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	s := openT(t, Options{Now: func() time.Time { return now }})
	put(t, s, histRec(1, now))
	theirs := histRec(2, now)
	theirs.SourceNode = "node2"
	put(t, s, theirs)
	if m, err := s.Walk().Next(10); err != nil || len(m) != 1 || m[0].ID != histRec(1, now).ID {
		t.Errorf("the marks of this node's own records: %v %v", m, err)
	}
	if n, err := s.AdoptOld([]Record{histRec(1, now), histRec(3, now)}, "node2"); err != nil || n != 1 {
		t.Errorf("%d written, %v", n, err)
	}
}
