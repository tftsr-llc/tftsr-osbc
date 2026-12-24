// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import "context"

// The nodes of a pair can both write the record of one call, under one identifier: the old node still knows a call that moved and its own timer ends it, or what was
// kept of a call runs out on a node that did not see its end. The copies are one record, the one that knows the end of the call best; the times of the two nodes are of two
// clocks, so they decide last.

// endRank says how well a record knows how its call ended: 0 not at all, 1 and 2 this node ended its own copy (forced, by the timer), 3 an end the parties or the script saw.
func endRank(r Record) int {
	switch {
	case !r.knows(UnknownEnd) || r.EndCause == CauseError:
		return 0
	case r.EndCause == CauseForced:
		return 1
	case r.EndCause == CauseMaxDuration:
		return 2
	}
	return 3
}

// better says whether a, and not b, is the record of the call that both are of. When they are equal it is false: the one that was there first stays.
func better(a, b Record) bool {
	ra, rb := endRank(a), endRank(b)
	if (ra == 0) != (rb == 0) {
		return rb == 0
	}
	if a.Answered != b.Answered {
		return a.Answered
	}
	if ra != rb {
		return ra > rb
	}
	if !a.EndTime.Equal(b.EndTime) {
		return a.EndTime.Before(b.EndTime)
	}
	return len(a.Unknown) < len(b.Unknown)
}

// differs says whether the filter asks for something that two copies of one record can say differently.
func (f Filter) differs() bool { return f.EndCause != "" || f.Trunk != "" || f.Result != "" }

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
			if better(r, at[r.ID]) && !f.Match(r) {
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
