// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import "context"

// Two records can have one identifier: the old node still knows a call that moved and its own timer ends it, or what was kept of a call runs out on a node that did not see its
// end, which is seen after all. One of them is shown. The record of the other node is a claim: it comes over an authenticated link, but a node that is faulty (or taken over) must
// not rewrite the history of this one. So, in this order (docs/CDR.md, "Two records of one call"):
//
//  1. The two must be of the same call: start, Call-ID, calling number, both called numbers and the emergency mark agree. If not, this node's own is shown and the conflict is counted.
//  2. An end that is known goes before one that is not (endRank 0).
//  3. An answered call goes before one that was not answered.
//  4. The higher endRank goes first: an end that a party or the script made, before a node that ended its own copy of the call.
//  5. Of two nodes that each ended their own copy (forced, the time limit) the earlier end is the end of the call. Which of the two causes it is says nothing: the later one ended
//     what was over.
//  6. Otherwise this node's own stays; of two of one kind the one that was there first.
//
// The times of the two nodes are of two clocks, so they decide only in 5, where nothing else can.

// endRank says how well a record knows how its call ended: 0 not at all, 1 this node ended its own copy (forced, or by the timer), 2 an end the parties or the script saw.
func endRank(r Record) int {
	switch {
	case !r.knows(UnknownEnd) || r.EndCause == CauseError:
		return 0
	case r.EndCause == CauseForced || r.EndCause == CauseMaxDuration:
		return 1
	}
	return 2
}

// sameCall says whether two records with one identifier agree on what no end of the call changes.
func sameCall(a, b Record) bool {
	return a.StartTime.Equal(b.StartTime) && a.CallID == b.CallID && a.CallerNumber == b.CallerNumber && a.CalledNumber == b.CalledNumber &&
		a.CalledNumberOriginal == b.CalledNumberOriginal && a.Emergency == b.Emergency && a.EmergencyMarker == b.EmergencyMarker
}

// better says whether a is to be shown in the place of b, the record of the same identifier that is shown so far (the order is above).
func better(a, b Record) bool {
	mine := a.SourceNode == "" && b.SourceNode != ""
	if !sameCall(a, b) {
		return mine
	}
	ra, rb := endRank(a), endRank(b)
	switch {
	case (ra == 0) != (rb == 0):
		return rb == 0
	case a.Answered != b.Answered:
		return a.Answered
	case ra != rb:
		return ra > rb
	case ra == 1 && !a.EndTime.Equal(b.EndTime):
		return a.EndTime.Before(b.EndTime)
	}
	return mine
}

// maxConflicts is how many identifiers are remembered as conflicts: more are not counted.
const maxConflicts = 10000

// compare is better, and counts a conflict (rule 1) between this node and the other one at the store.
func (s *Store) compare(a, b Record) bool {
	if (a.SourceNode == "") != (b.SourceNode == "") && !sameCall(a, b) {
		s.conflictMu.Lock()
		if s.conflicts == nil {
			s.conflicts = map[string]struct{}{}
		}
		if len(s.conflicts) < maxConflicts {
			s.conflicts[a.ID] = struct{}{}
		}
		s.conflictMu.Unlock()
	}
	return better(a, b)
}

// Conflicts is how many records of the other node were read, since this store was opened, that have the identifier of one of this node's and say another call. They are not shown.
func (s *Store) Conflicts() int {
	s.conflictMu.Lock()
	defer s.conflictMu.Unlock()
	return len(s.conflicts)
}

// differs says whether the filter asks for something that two copies of one record can say differently (all but the times: a copy with another start stands in another place).
func (f Filter) differs() bool {
	return f.EndCause != "" || f.Trunk != "" || f.Result != "" || f.Number != "" || f.Emergency != nil || f.CallID != "" || f.Direction != ""
}

// copies gives the records of the store with one of the identifiers, reading only the files that can hold a call that started between from and to (Unix seconds).
func (s *Store) copies(ctx context.Context, ids map[string]bool, from, to int64, fn func(Record)) error {
	limit := to + int64(maxSlack.Seconds())
	for _, fi := range s.files() {
		if !fi.open && (fi.max < from || fi.min > limit) {
			continue
		}
		if _, err := s.scanCtx(ctx, fi, func(r Record) bool {
			if ids[r.ID] {
				fn(r)
			}
			return true
		}); err != nil {
			return err
		}
	}
	return nil
}

// folded leaves out the records of which another store has the better copy, when that copy does not match the filter (a better one that matches is in recs already).
func folded(ctx context.Context, stores []*Store, f Filter, recs []Record) ([]Record, error) {
	if len(stores) < 2 || !f.differs() || len(recs) == 0 {
		return recs, nil
	}
	at := map[string]Record{}
	ids := map[string]bool{}
	from, to := recs[0].StartTime.Unix(), recs[0].StartTime.Unix()
	for _, r := range recs {
		at[r.ID], ids[r.ID] = r, true
		from, to = min(from, r.StartTime.Unix()), max(to, r.StartTime.Unix())
	}
	out := map[string]bool{}
	for _, s := range stores {
		if err := s.copies(ctx, ids, from, to, func(r Record) {
			if stores[0].compare(r, at[r.ID]) && !f.Match(r) {
				out[r.ID] = true
			}
		}); err != nil {
			return nil, err
		}
	}
	var keep []Record
	for _, r := range recs {
		if !out[r.ID] {
			keep = append(keep, r)
		}
	}
	return keep, nil
}
