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
		"the same end, one that knows it all":     {foldRec(foldID, CauseCallerHangup, true, 60), partial},
		"an answered end not seen, and a ringing": {lost, rang},
	} {
		for _, swap := range []bool{false, true} {
			own, peer := openT(t, Options{Dir: t.TempDir()}), openT(t, Options{Dir: t.TempDir()})
			a, b := tc.best, tc.other
			if swap {
				a, b = b, a
			}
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
