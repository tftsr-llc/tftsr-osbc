// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSinceAscendingBoundedAndFromEnd(t *testing.T) {
	s := openT(t, Options{MaxFileBytes: 4096})
	for i := 0; i < 40; i++ {
		_, _ = s.Append([]Record{rec(i)})
	}
	got, err := s.Since(0, 15)
	if err != nil || len(got) != 15 {
		t.Fatalf("%d %v", len(got), err)
	}
	for i := 1; i < len(got); i++ {
		if got[i].EndTime.Before(got[i-1].EndTime) {
			t.Fatal("not ascending by end time")
		}
	}
	from := rec(30).EndTime.Unix()
	got, _ = s.Since(from, 100)
	if len(got) != 10 || got[0].ID != rec(30).ID {
		t.Fatalf("%d records from %d, first %s", len(got), from, got[0].ID)
	}
	if got, _ := s.Since(rec(39).EndTime.Unix()+1, 10); len(got) != 0 {
		t.Fatal("records past the end")
	}
}

func TestBatchSize(t *testing.T) {
	var recs []Record
	for i := 0; i < 500; i++ {
		recs = append(recs, rec(i))
	}
	b := Batch(recs)
	if len(b) == 0 || len(b) > MaxBatchRecords {
		t.Fatalf("%d", len(b))
	}
	big := rec(1, func(r *Record) { r.Reason = strings.Repeat("a", MaxReason) })
	if n := len(Batch([]Record{big, big, big})); n != 3 {
		t.Fatalf("%d", n)
	}
}

func TestAdoptPeerValidatesAndMarks(t *testing.T) {
	s := openT(t, Options{})
	hostile := []Record{
		rec(1, func(r *Record) { r.ID = "zz" }),
		rec(2, func(r *Record) { r.Direction = "sideways" }),
		rec(3, func(r *Record) { r.EndCause = "angry" }),
		rec(4, func(r *Record) { r.Status = 42 }),
		rec(5, func(r *Record) { r.StartTime = time.Unix(5, 0) }),
		rec(6, func(r *Record) { r.EmergencyMarker = "bogus" }),
		rec(7, func(r *Record) { r.CallID = "" }),
		rec(8, func(r *Record) { r.Src = "not an addr" }),
	}
	n, err := s.AdoptPeer(hostile, "node2")
	if n != 0 || err != nil || s.PeerSkipped() != uint64(len(hostile)) {
		t.Fatalf("hostile batch taken: %d %v, %d skipped", n, err, s.PeerSkipped())
	}
	ok := rec(9, func(r *Record) {
		r.CallerNumber = "1\x1b[31m5\n55" + strings.Repeat("9", 300)
		r.SourceNode = "forged"
		r.Reason = "x\x00y"
	})
	n, err = s.AdoptPeer([]Record{ok, rec(10)}, "node\n2")
	if err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	p, _ := s.Query(Filter{}, "", 10)
	for _, r := range p.Records {
		if r.SourceNode != "node?2" {
			t.Fatalf("source node %q", r.SourceNode)
		}
		if len(r.CallerNumber) > MaxNumber || strings.ContainsAny(r.CallerNumber+r.Reason, "\x1b\n\x00") {
			t.Fatalf("not cleaned: %q", r.CallerNumber)
		}
	}
	if n, _ := s.AdoptPeer([]Record{rec(10)}, "node2"); n != 0 {
		t.Fatal("a duplicate was taken")
	}
	var many []Record
	for i := 0; i < MaxBatchRecords+1; i++ {
		many = append(many, rec(100+i))
	}
	if _, err := s.AdoptPeer(many, "node2"); err == nil {
		t.Fatal("a batch over the limit was taken")
	}
	_ = fmt.Sprint
}

// M1: a record the receiver does not know the direction or the cause of (a node that was upgraded first) is skipped and counted: the rest of the batch is taken,
// and the sender is not held back by it.
func TestARecordOfAnUnknownKindDoesNotStopTheBatch(t *testing.T) {
	s := openT(t, Options{})
	newer := rec(1, func(r *Record) { r.Direction = "sideways" })
	n, err := s.AdoptPeer([]Record{newer, rec(2), rec(3, func(r *Record) { r.EndCause = "new_cause" }), rec(4)}, "node2")
	if err != nil || n != 2 || s.PeerSkipped() != 2 {
		t.Fatalf("%d %v %d", n, err, s.PeerSkipped())
	}
	if p, _ := s.Query(Filter{}, "", 10); len(p.Records) != 2 {
		t.Fatalf("%d records", len(p.Records))
	}
}

// L4: the same record twice in the files (a write that could not be cut back, then written again) is given once.
func TestSinceGivesARecordOnceThoughItIsInTheFilesTwice(t *testing.T) {
	s := openT(t, Options{})
	if _, err := s.Append([]Record{rec(1), rec(2)}); err != nil {
		t.Fatal(err)
	}
	line, _ := rec(1).Line()
	f, err := os.OpenFile(filepath.Join(s.o.Dir, currentName), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write(line)
	_ = f.Close()
	got, err := s.Since(0, 10)
	if err != nil || len(got) != 2 {
		t.Fatalf("%d %v", len(got), err)
	}
}

// A record of the other node that names a field outside the set, or ends more than a day from now, is not taken. A clock that is a little ahead is no reason.
func TestARecordOfThePeerFromTheFutureIsRefused(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	s := openT(t, Options{Now: func() time.Time { return now }})
	at := func(n int, end time.Time) Record {
		return rec(n, func(r *Record) { r.StartTime, r.EndTime, r.AnswerTime, r.RingTime = now, end, nil, nil })
	}
	odd := at(3, now)
	odd.Unknown = []string{"surprise"}
	n, err := s.AdoptPeer([]Record{at(1, now.Add(25*time.Hour)), at(2, now.Add(23*time.Hour)), odd}, "node2")
	if err != nil || n != 1 || s.PeerSkipped() != 2 {
		t.Errorf("%d taken, %d skipped, %v", n, s.PeerSkipped(), err)
	}
}
