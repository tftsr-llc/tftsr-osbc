// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"encoding/json"
	"errors"
	"net"
	"slices"
	"sort"
	"time"
)

// The bounds of a batch told to the other node of the pair.
const (
	MaxBatchRecords = 200
	MaxBatchBytes   = 128 << 10
)

// Since gives the records that ended at or after endUnix, oldest end first, at most max (and at most MaxBatchRecords * 5 is the caller's business). Files that end
// before endUnix are not opened.
func (s *Store) Since(endUnix int64, max int) ([]Record, error) {
	if max <= 0 {
		return nil, nil
	}
	var out []Record
	held := map[string]Record{}    // a record twice in the files (a write that could not be cut back, an end that was seen after all) is told once, the better one
	for _, fi := range s.files() { // oldest first, the open file last
		if !fi.open && fi.max < endUnix {
			continue
		}
		// enough is held and nothing in this file ends before what is held ends: it is not read (the open file's range is not known, so it is)
		if len(out) >= max && !fi.open && fi.min > out[max-1].EndTime.Unix() {
			continue
		}
		var part []Record
		if _, err := s.scan(fi, func(r Record) bool {
			if h, twice := held[r.ID]; r.EndTime.Unix() >= endUnix && (!twice || better(r, h)) {
				held[r.ID] = r
				part = append(part, r)
			}
			return true
		}); err != nil {
			return nil, err
		}
		out = slices.DeleteFunc(append(out, part...), func(r Record) bool { return better(held[r.ID], r) })
		// a record's end time inside a file is not strictly sorted: sort, and keep only the oldest max (memory is bounded by max plus one file's matches)
		sort.SliceStable(out, func(i, j int) bool { return out[i].EndTime.Before(out[j].EndTime) })
		if len(out) > max {
			out = out[:max]
		}
	}
	if len(out) > max {
		out = out[:max]
	}
	return out, nil
}

// Batch cuts recs to what one frame may hold: at most MaxBatchRecords records and MaxBatchBytes of JSON.
func Batch(recs []Record) []Record {
	size := 0
	for i, r := range recs {
		b, err := json.Marshal(r)
		if err != nil || i >= MaxBatchRecords || size+len(b)+1 > MaxBatchBytes {
			return recs[:i]
		}
		size += len(b) + 1
	}
	return recs
}

// validPeer checks a record from the other node as if it were hostile, and returns it cleaned. Nothing is recomputed from what the sender says except what a
// reader of the record would trust: the closed sets, the ranges and the shapes are enforced here.
func validPeer(r Record, peer string, now time.Time) (Record, error) {
	if !validID(r.ID) {
		return r, errors.New("cdr: a record of the peer has no identifier")
	}
	lo, hi := time.Unix(minEpoch, 0), time.Unix(maxEpoch, 0)
	if r.EndTime.After(now.Add(24 * time.Hour)) { // it would outlive the retention, and stand before all others
		return r, errors.New("cdr: a record of the peer ends in the future")
	}
	for _, t := range []time.Time{r.StartTime, r.EndTime} {
		if t.Before(lo) || t.After(hi) {
			return r, errors.New("cdr: a record of the peer has a time out of range")
		}
	}
	if r.EndTime.Before(r.StartTime) {
		return r, errors.New("cdr: a record of the peer ends before it starts")
	}
	for _, t := range []*time.Time{r.RingTime, r.AnswerTime} {
		if t != nil && (t.Before(lo) || t.After(hi)) {
			return r, errors.New("cdr: a record of the peer has a time out of range")
		}
	}
	if r.Status < 100 || r.Status > 699 {
		return r, errors.New("cdr: a record of the peer has a status out of range")
	}
	if !in(r.Direction, Directions()) || !in(r.EndCause, Causes()) {
		return r, errors.New("cdr: a record of the peer names a direction or a cause outside the set")
	}
	if r.EmergencyMarker != "" && !in(r.EmergencyMarker, Markers()) {
		return r, errors.New("cdr: a record of the peer names a marker outside the set")
	}
	if r.DurationSeconds < 0 || r.TotalSeconds < 0 || r.PDDSeconds != nil && *r.PDDSeconds < 0 {
		return r, errors.New("cdr: a record of the peer has a negative time")
	}
	if !protos[r.SrcTransport] || r.DstTransport != "" && !protos[r.DstTransport] {
		return r, errors.New("cdr: a record of the peer has a transport outside the set")
	}
	if h, _, err := net.SplitHostPort(r.Src); err != nil || net.ParseIP(h) == nil {
		return r, errors.New("cdr: a record of the peer has no source address")
	}
	if !validUnknown(r.Unknown) {
		return r, errors.New("cdr: a record of the peer names an unknown field outside the set")
	}
	r.CallID = Clean(r.CallID, MaxCallID)
	if r.CallID == "" {
		return r, errors.New("cdr: a record of the peer has no Call-ID")
	}
	r.Node, r.SourceNode = Clean(r.Node, MaxName), Clean(peer, MaxName)
	r.CallerNumber, r.CallerPAI = Clean(r.CallerNumber, MaxNumber), Clean(r.CallerPAI, MaxNumber)
	r.CalledNumber, r.CalledNumberOriginal = Clean(r.CalledNumber, MaxNumber), Clean(r.CalledNumberOriginal, MaxNumber)
	r.IngressTrunk, r.EgressTrunk = Clean(r.IngressTrunk, MaxName), Clean(r.EgressTrunk, MaxName)
	r.Reason = Clean(r.Reason, MaxReason)
	r.Dst = Clean(r.Dst, MaxURI)
	r.Emergency = r.EmergencyMarker != "" || r.Emergency
	return r, nil
}

// AdoptPeer takes a batch of records from the other node of the pair into this (the peer) store, marking each with the node it came from. A record that is not right
// (it was not made by this software, or by a newer one) is skipped and counted (PeerSkipped); the rest of the batch is taken.
func (s *Store) AdoptPeer(recs []Record, peerNode string) (int, error) {
	out, err := s.peerRecords(recs, peerNode)
	if err != nil {
		return 0, err
	}
	return s.Append(out)
}

// peerRecords is the records of a batch that are right, marked with the node they came from.
func (s *Store) peerRecords(recs []Record, peerNode string) ([]Record, error) {
	if len(recs) > MaxBatchRecords {
		return nil, errors.New("cdr: the batch of the peer is larger than a batch may be")
	}
	out := make([]Record, 0, len(recs))
	for _, r := range recs {
		v, err := validPeer(r, peerNode, s.o.Now())
		if err != nil {
			// a record this version does not understand (a direction or a cause a newer node knows): skipped and counted, so that it does not hold the others back
			s.peerSkipped.Add(1)
			continue
		}
		out = append(out, v)
	}
	return out, nil
}

// PeerSkipped is how many records of the other node AdoptPeer has skipped since this store was opened.
func (s *Store) PeerSkipped() uint64 { return s.peerSkipped.Load() }
