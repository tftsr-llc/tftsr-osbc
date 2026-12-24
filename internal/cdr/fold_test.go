// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"context"
	"testing"
	"time"
)

func foldRec(id string, cause string, answered bool, end int) Record {
	t := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	a := t.Add(5 * time.Second)
	r := Record{ID: id, CallID: "c@x", StartTime: t, EndTime: t.Add(time.Duration(end) * time.Second), CallerNumber: "100", CalledNumber: "911", CalledNumberOriginal: "911",
		Direction: DirInbound, Src: "192.0.2.1:5060", SrcTransport: "udp", Status: 200, EndCause: cause, Answered: answered}
	if answered {
		r.AnswerTime = &a
	}
	return r
}

func put(t *testing.T, s *Store, r Record) {
	t.Helper()
	if n, err := s.Append([]Record{r}); err != nil || n != 1 {
		t.Fatalf("%d records written, %v", n, err)
	}
}

const foldID = "0000000000000000000000aa"

// The two nodes of a pair can both write the record of one call (the old node's timer fires on its own copy, or an entry runs out where the end was not seen): the reader is given one,
// the one that knows the end, whichever store it is in.
func TestTwoRecordsOfOneCallAreOne(t *testing.T) {
	lost := foldRec(foldID, CauseError, true, 200)
	lost.Unknown = []string{UnknownDuration, UnknownEnd}
	rang := foldRec(foldID, CauseError, false, 100)
	rang.Unknown = []string{UnknownRing, UnknownStatus, UnknownEnd}
	partial := foldRec(foldID, CauseCallerHangup, true, 60)
	partial.Unknown = []string{UnknownRing}
	for name, tc := range map[string]struct{ best, other Record }{
		"a hangup and the other node's timer":     {foldRec(foldID, CauseCallerHangup, true, 60), foldRec(foldID, CauseMaxDuration, true, 3600)},
		"a hangup and an end that was forced":     {foldRec(foldID, CauseCalleeHangup, true, 60), foldRec(foldID, CauseForced, true, 40)},
		"a timer and an end that was not seen":    {foldRec(foldID, CauseMaxDuration, true, 3600), lost},
		"a hangup and an end that was not seen":   {partial, lost},
		"a refusal and an end that was not seen":  {foldRec(foldID, CauseBusy, false, 9), rang},
		"answered and not":                        {foldRec(foldID, CauseForced, true, 60), foldRec(foldID, CauseNoAnswer, false, 9)},
		"two timers, the first to fire":           {foldRec(foldID, CauseMaxDuration, true, 3600), foldRec(foldID, CauseMaxDuration, true, 3602)},
		"forced, and the other node's timer":      {foldRec(foldID, CauseForced, true, 120), foldRec(foldID, CauseMaxDuration, true, 3600)},
		"a timer, and forced on the other node":   {foldRec(foldID, CauseMaxDuration, true, 3600), foldRec(foldID, CauseForced, true, 3700)},
		"a refusal and an answered end not seen":  {foldRec(foldID, CauseBusy, false, 9), lost},
		"an answered end not seen, and a ringing": {lost, rang},
	} {
		for _, swap := range []bool{false, true} {
			own, peer := openT(t, Options{Dir: t.TempDir()}), openT(t, Options{Dir: t.TempDir()})
			a, b := tc.best, tc.other
			if swap {
				a, b = b, a
			}
			b.SourceNode = "node2"
			put(t, own, a)
			put(t, peer, b)
			stores := []*Store{own, peer}
			same := func(how string, r Record) {
				if r.EndCause != tc.best.EndCause || !r.EndTime.Equal(tc.best.EndTime) || len(r.Unknown) != len(tc.best.Unknown) {
					t.Errorf("%s (swapped %v), %s: got %s at %s unknown %v", name, swap, how, r.EndCause, r.EndTime, r.Unknown)
				}
			}
			p, err := QueryAll(context.Background(), stores, Filter{}, "", 10)
			if err != nil || len(p.Records) != 1 {
				t.Fatalf("%s: %d records, %v", name, len(p.Records), err)
			}
			same("page", p.Records[0])
			r, ok, err := GetAll(context.Background(), stores, foldID)
			if err != nil || !ok {
				t.Fatalf("%s: %v %v", name, ok, err)
			}
			same("one", r)
			n := 0
			if err := Export(context.Background(), stores, Filter{}, 10, func(r Record) error { n++; same("export", r); return nil }); err != nil || n != 1 {
				t.Errorf("%s: %d records exported, %v", name, n, err)
			}
			// the copy that is not the one shown is not found under what only it says
			if tc.best.EndCause != tc.other.EndCause {
				for _, get := range []func(Filter) int{
					func(f Filter) int { p, _ := QueryAll(context.Background(), stores, f, "", 10); return len(p.Records) },
					func(f Filter) int {
						n := 0
						_ = Export(context.Background(), stores, f, 10, func(Record) error { n++; return nil })
						return n
					},
				} {
					if n := get(Filter{EndCause: tc.other.EndCause}); n != 0 {
						t.Errorf("%s (swapped %v): found as %s", name, swap, tc.other.EndCause)
					}
					if n := get(Filter{EndCause: tc.best.EndCause}); n != 1 {
						t.Errorf("%s (swapped %v): not found as %s", name, swap, tc.best.EndCause)
					}
				}
			}
		}
	}
}

// The two copies know the end equally well: this node's own stays, whatever the other node says of times and unknown fields.
func TestTheOwnRecordStaysWhenThePeersIsNoBetter(t *testing.T) {
	mine := foldRec(foldID, CauseCallerHangup, true, 600)
	peers := foldRec(foldID, CauseCalleeHangup, true, 6)
	peers.SourceNode = "node2"
	if !better(mine, peers) || better(peers, mine) || better(mine, mine) {
		t.Error("which of the two is read first decides")
	}
	mine.Unknown = []string{UnknownRing}
	for name, theirs := range map[string]Record{
		"an earlier end":     foldRec(foldID, CauseCallerHangup, true, 6),
		"the other hangup":   foldRec(foldID, CauseCalleeHangup, true, 6),
		"nothing is unknown": foldRec(foldID, CauseCallerHangup, true, 600),
	} {
		shownIs(t, name, mine, theirs, mine, 0)
	}
}

// A copy that is not of the same call (another start, Call-ID, number or emergency mark) never takes the place of this node's, though it claims to know the end better. It is counted.
func TestARecordOfThePeerThatSaysAnotherCallIsAConflict(t *testing.T) {
	mine := foldRec(foldID, CauseForced, true, 600)
	mine.Emergency, mine.EmergencyMarker = true, "number"
	for name, change := range map[string]func(*Record){
		"start":     func(r *Record) { r.StartTime = r.StartTime.Add(-time.Second) },
		"later":     func(r *Record) { r.StartTime = r.StartTime.Add(time.Second) },
		"call-id":   func(r *Record) { r.CallID = "d@x" },
		"caller":    func(r *Record) { r.CallerNumber = "000" },
		"dialled":   func(r *Record) { r.CalledNumberOriginal = "12345" },
		"called":    func(r *Record) { r.CalledNumber = "12345" },
		"emergency": func(r *Record) { r.Emergency, r.EmergencyMarker = false, "" },
	} {
		theirs := mine
		theirs.EndCause = CauseCallerHangup
		change(&theirs)
		shownIs(t, name, mine, theirs, mine, 1)
	}
	// it is not found under what only it says either
	theirs := mine
	theirs.CalledNumberOriginal, theirs.Emergency, theirs.EmergencyMarker, theirs.EndCause = "12345", false, "", CauseCallerHangup
	own, peer := twoStores(t, mine, theirs)
	no := false
	for _, f := range []Filter{{Number: "12345"}, {Emergency: &no}, {EndCause: CauseCallerHangup}} {
		if p, err := QueryAll(context.Background(), []*Store{own, peer}, f, "", 10); err != nil || len(p.Records) != 0 {
			t.Errorf("%+v finds the copy of the other node: %v, %v", f, p.Records, err)
		}
	}
	// ... and does not shift the page: the records stay in the order of their starts
	before := foldRec("0000000000000000000000ab", CauseCallerHangup, true, 60)
	before.StartTime = before.StartTime.Add(10 * time.Second)
	put(t, own, before)
	theirs = mine
	theirs.StartTime, theirs.EndCause = theirs.StartTime.Add(20*time.Second), CauseCallerHangup
	_, late := twoStores(t, mine, theirs)
	p, err := QueryAll(context.Background(), []*Store{own, late}, Filter{}, "", 10)
	if err != nil || len(p.Records) != 2 || p.Records[0].ID != before.ID || p.Records[1].SourceNode != "" {
		t.Errorf("the page: %+v, %v", p.Records, err)
	}
}

func twoStores(t *testing.T, mine, theirs Record) (own, peer *Store) {
	t.Helper()
	own, peer = openT(t, Options{Dir: t.TempDir()}), openT(t, Options{Dir: t.TempDir()})
	theirs.SourceNode = "node2"
	put(t, own, mine)
	put(t, peer, theirs)
	return own, peer
}

func shownIs(t *testing.T, name string, mine, theirs, want Record, conflicts int) {
	t.Helper()
	own, peer := twoStores(t, mine, theirs)
	stores := []*Store{own, peer}
	same := func(how string, r Record) {
		if r.SourceNode != want.SourceNode || r.EndCause != want.EndCause || !r.EndTime.Equal(want.EndTime) || r.CallerNumber != want.CallerNumber || r.Emergency != want.Emergency {
			t.Errorf("%s, %s: %+v", name, how, r)
		}
	}
	p, err := QueryAll(context.Background(), stores, Filter{}, "", 10)
	if err != nil || len(p.Records) != 1 {
		t.Fatalf("%s: %d records, %v", name, len(p.Records), err)
	}
	same("page", p.Records[0])
	r, ok, err := GetAll(context.Background(), stores, foldID)
	if err != nil || !ok {
		t.Fatalf("%s: %v %v", name, ok, err)
	}
	same("one", r)
	if err := Export(context.Background(), stores, Filter{}, 10, func(r Record) error { same("export", r); return nil }); err != nil {
		t.Fatal(err)
	}
	if n := own.Conflicts(); n != conflicts {
		t.Errorf("%s: %d conflicts counted, want %d", name, n, conflicts)
	}
}

// The end of a call that no node had seen is seen after all: the same store takes the better record, and shows it, also after it was opened again.
func TestTheRealEndIsTakenAfterALostOne(t *testing.T) {
	lost := foldRec(foldID, CauseError, true, 200)
	lost.Unknown = []string{UnknownDuration, UnknownEnd}
	found := foldRec(foldID, CauseCallerHangup, true, 1800)
	dir := t.TempDir()
	s := openT(t, Options{Dir: dir})
	put(t, s, lost)
	if n, _ := s.Append([]Record{lost}); n != 0 {
		t.Error("the lost one was written twice")
	}
	s.Close()
	s = openT(t, Options{Dir: dir})
	put(t, s, found)
	if n, _ := s.Append([]Record{found, lost}); n != 0 {
		t.Errorf("%d written after the end was known", n)
	}
	s.Close()
	s = openT(t, Options{Dir: dir})
	if n, _ := s.Append([]Record{found, lost}); n != 0 {
		t.Errorf("%d written after the store was opened again", n)
	}
	r, ok, err := s.Get(foldID)
	if err != nil || !ok || r.EndCause != CauseCallerHangup {
		t.Errorf("one: %+v %v %v", r, ok, err)
	}
	if p, err := s.Query(Filter{}, "", 10); err != nil || len(p.Records) != 1 || p.Records[0].EndCause != CauseCallerHangup {
		t.Errorf("page: %+v %v", p.Records, err)
	}
	if rs, err := s.Since(0, 10); err != nil || len(rs) != 1 || rs[0].EndCause != CauseCallerHangup {
		t.Errorf("told to the other node: %+v %v", rs, err)
	}
	both := openT(t, Options{Dir: t.TempDir()})
	if n, err := both.Append([]Record{lost, found}); err != nil || n != 2 {
		t.Errorf("in one batch: %d %v", n, err)
	}
	if r, _, _ := both.Get(foldID); r.EndCause != CauseCallerHangup {
		t.Errorf("in one batch: %s", r.EndCause)
	}
}
