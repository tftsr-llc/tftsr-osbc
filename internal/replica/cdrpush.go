// SPDX-License-Identifier: AGPL-3.0-only

package replica

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

// The records of calls go to the standby in two streams (docs/HA-REPLICATION.md, "Call records"). What ends now is told as it is written, with every step. What is older is looked
// at from the newest to the oldest: the standby is asked which of the records it lacks, and is sent those. The records are personal data, so everything here goes only in the sealed class.
// A failure raises no alarm of its own (the push of the configuration alarms for a standby that cannot be reached) and is logged once.

const (
	// cdrOverlap is how far back each batch starts from the last end time told: a record is written to the store a moment after it ended, and the standby drops
	// what it has by identifier. The identifiers told inside that window are kept, so nothing is told twice.
	cdrOverlap = 2
	// cdrLiveBack is how far back the live stream of a sender that starts begins: a finished call waits in the queue of the signalling service for up to two minutes.
	cdrLiveBack = 180
	// cdrLiveBatches is the most batches of the live stream in one step: 200 calls a second.
	cdrLiveBatches = 5
	// cdrFarBehind: a live stream that has this much left after a step goes on at the newest record, and the history brings the rest.
	cdrFarBehind = 60
	// cdrHistoryTime and cdrHistoryRequests bound what a step spends on the history: it shares its turn with the configuration, and the host with the calls.
	cdrHistoryTime     = time.Second
	cdrHistoryRequests = 25
	// cdrOldPeer is how many records a standby of the release before is told: the last ones it recognises (it would write older ones again).
	cdrOldPeer = 50000
)

// cdrHistory is where the look at the history is.
type cdrHistory struct {
	walk    *cdr.Walk
	marks   []cdr.Mark   // asked for next
	pending []cdr.Record // the standby lacks them, newest first
	recheck bool         // this walk looks at the newest records only, unless the standby lacks most of them
	last    bool         // nothing more after what is pending
	again   time.Time    // the next walk not before; zero: the first one is still to be made
	next    time.Time    // not before, after a failure
	failed  bool         // a failure was logged and nothing has worked since
	old     bool         // the standby does not know the question
	oldLeft int          // how many records it is still told
	oldTold bool         // it was told all it is told
}

// refusedAs says whether the standby refused the request itself with one of the reasons.
func refusedAs(err error, reasons ...string) bool {
	var re *ha.SyncRefused
	if !errors.As(err, &re) {
		return false
	}
	for _, r := range reasons {
		if re.Reason == PeerPrefix+r {
			return true
		}
	}
	return false
}

// callSealed sends one request in the sealed class.
func (s *Sender) callSealed(ctx context.Context, m map[string]any) ([]byte, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return s.Call(ctx, append([]byte{ha.SealedClass}, b...))
}

// sendRecords sends a batch with the request op. A standby of the release before refuses a record with a field it does not know: it gets it without what is said to be unknown.
func (s *Sender) sendRecords(ctx context.Context, op string, batch []cdr.Record) error {
	_, err := s.callSealed(ctx, map[string]any{"op": op, "cdr": batch})
	if !refusedAs(err, "cdr: the records are not a list of records, or too many") {
		return err
	}
	plain := append([]cdr.Record(nil), batch...)
	had := false
	for i := range plain {
		had = had || len(plain[i].Unknown) > 0
		plain[i].Unknown = nil
	}
	if !had {
		return err
	}
	_, err = s.callSealed(ctx, map[string]any{"op": op, "cdr": plain})
	return err
}

// batchOf is the next batch of recs: never empty while there are records (one the store wrote always fits).
func batchOf(recs []cdr.Record) []cdr.Record {
	if b := cdr.Batch(recs); len(b) > 0 || len(recs) == 0 {
		return b
	}
	return recs[:1]
}

func (s *Sender) isActive() bool {
	role, err := s.Role()
	return err == nil && role == "active"
}

// pushCDR tells the standby the records of the calls that ended since the last ones told. The cursor is kept only in memory: a sender that starts begins a few minutes back (with
// no history to look at, at the oldest record), and the standby drops what it has.
func (s *Sender) pushCDR(ctx context.Context) {
	if s.CDR == nil {
		return
	}
	now := s.Now()
	if now.Before(s.cdrNext) {
		return
	}
	if s.cdrAfter == 0 && s.CDRHistory != nil {
		s.cdrAfter = now.Unix() - cdrLiveBack
	}
	batches := 1
	if s.CDRHistory != nil {
		batches = cdrLiveBatches
	}
	for range batches {
		if !s.pushLive(ctx, now) {
			return
		}
	}
	if s.CDRHistory != nil && s.cdrAfter < now.Unix()-cdrFarBehind {
		s.cdrAfter, s.cdrTold, s.hist = now.Unix()-cdrOverlap, nil, cdrHistory{old: s.hist.old, oldTold: s.hist.oldTold}
	}
}

// pushLive tells one batch, and says whether there may be more.
func (s *Sender) pushLive(ctx context.Context, now time.Time) bool {
	recs, err := s.CDR(s.cdrAfter, cdr.MaxBatchRecords+len(s.cdrTold))
	if err != nil {
		s.cdrNext = now.Add(authRetry)
		if !s.cdrFail {
			s.Logf("replica: the records of calls could not be read to tell the standby: %s", clean(err.Error()))
		}
		s.cdrFail = true
		return false
	}
	var out []cdr.Record
	for _, r := range recs {
		if e, told := s.cdrTold[r.ID]; (!told || e != r.EndTime.Unix()) && r.SourceNode == "" { // what came from the other node goes back to nobody
			out = append(out, r)
		}
	}
	batch := batchOf(out)
	if len(batch) == 0 || !s.isActive() {
		return false
	}
	if err := s.sendRecords(ctx, "cdr", batch); err != nil {
		s.cdrNext = now.Add(authRetry)
		if !s.cdrFail {
			s.Logf("replica: the records of calls could not be told to the standby: %s", clean(err.Error()))
		}
		s.cdrFail = true
		return false
	}
	s.cdrFail = false
	if s.cdrTold == nil {
		s.cdrTold = map[string]int64{}
	}
	for _, r := range batch {
		s.cdrTold[r.ID] = r.EndTime.Unix()
	}
	if next := batch[len(batch)-1].EndTime.Unix() - cdrOverlap; next > s.cdrAfter {
		s.cdrAfter = next
	}
	for id, e := range s.cdrTold { // what ended before the window is not asked for again
		if e < s.cdrAfter {
			delete(s.cdrTold, id)
		}
	}
	return len(out) > len(batch) || len(batch) == cdr.MaxBatchRecords
}

// pushHistory brings the standby what it lacks of this node's past, a part with every step. When all of it has been looked at, the newest records are looked at again every
// ReofferEvery: a record can be written late, and a standby can have been rebuilt.
func (s *Sender) pushHistory(ctx context.Context) {
	if s.CDRHistory == nil {
		return
	}
	start := s.Now()
	if start.Before(s.hist.next) {
		return
	}
	for range cdrHistoryRequests {
		if s.Now().Sub(start) >= cdrHistoryTime || !s.isActive() {
			return
		}
		more, err := s.historyStep(ctx, start)
		if err != nil {
			s.hist.next = start.Add(authRetry)
			if !s.hist.failed {
				s.Logf("replica: the history of calls could not be brought to the standby: %s", clean(err.Error()))
			}
			s.hist.failed = true
			return
		}
		if !more {
			return
		}
		s.hist.failed = false
	}
}

// historyStep makes one request, and says whether there is more to do now.
func (s *Sender) historyStep(ctx context.Context, now time.Time) (bool, error) {
	h := &s.hist
	if len(h.pending) > 0 {
		return true, s.sendPending(ctx)
	}
	if h.walk != nil && h.last {
		h.walk, h.marks, h.again, h.oldTold = nil, nil, now.Add(ReofferEvery), h.old
		return false, nil
	}
	if h.walk == nil {
		if now.Before(h.again) {
			return false, nil
		}
		h.walk, h.marks, h.last, h.recheck, h.oldLeft = s.CDRHistory(), nil, false, !h.again.IsZero(), cdrOldPeer
	}
	if len(h.marks) == 0 {
		m, err := h.walk.Next(cdr.MaxMarks)
		if err != nil {
			return false, err
		}
		if h.marks = m; len(m) == 0 {
			h.last = true
			return true, nil
		}
	}
	lack, err := s.askLack(ctx, h.marks)
	if err != nil {
		return false, err
	}
	n := 0
	for _, l := range lack {
		if l {
			n++
		}
	}
	if n > 0 {
		recs, err := h.walk.Fetch(h.marks, lack)
		if err != nil {
			return false, err
		}
		h.pending = recs
	}
	if h.recheck {
		if h.last = 2*n <= len(h.marks); !h.last {
			h.recheck = false // a standby that lacks most of the newest records is not the one that had them
		}
	}
	h.marks = nil
	return true, nil
}

// askLack asks the standby which of the records it lacks. One that does not know the question lacks, once, the newest cdrOldPeer.
func (s *Sender) askLack(ctx context.Context, marks []cdr.Mark) ([]bool, error) {
	h := &s.hist
	if h.old && h.oldLeft < cdrOldPeer { // it said so for this walk
		return s.oldLack(marks), nil
	}
	res, err := s.callSealed(ctx, map[string]any{"op": "cdrlack", "marks": cdr.MarkBytes(marks)})
	if refusedAs(err, "the request is not a replication request", "the request is of a kind this node does not know") {
		h.old = true
		return s.oldLack(marks), nil
	}
	if err != nil {
		return nil, err
	}
	if h.old { // it was upgraded: all of the history is looked at
		h.old, h.oldTold, h.recheck = false, false, false
	}
	var a struct {
		Lack []byte `json:"lack"`
	}
	if err := json.Unmarshal(res, &a); err != nil {
		return nil, errors.New("the answer of the standby is not one")
	}
	return cdr.ParseLack(a.Lack, len(marks))
}

func (s *Sender) oldLack(marks []cdr.Mark) []bool {
	h := &s.hist
	lack := make([]bool, len(marks))
	if h.oldTold {
		h.last, h.recheck = true, false
		return lack
	}
	h.recheck = false
	for i := range lack {
		if lack[i] = h.oldLeft > 0; lack[i] {
			h.oldLeft--
		}
	}
	if h.oldLeft == 0 {
		h.last = true
	}
	return lack
}

// sendPending sends one batch of what the standby lacks.
func (s *Sender) sendPending(ctx context.Context) error {
	h := &s.hist
	op := "cdrold"
	if h.old {
		op = "cdr"
	}
	batch := batchOf(h.pending)
	err := s.sendRecords(ctx, op, batch)
	var re *ha.SyncRefused
	if errors.As(err, &re) && strings.HasPrefix(re.Reason, PeerPrefix+"cdr: ") {
		// the batch is what it refuses: it must not hold the rest of the history back for ever
		s.Logf("replica: the standby refused %d records of the history of calls: %s", len(batch), clean(re.Reason))
		err = nil
	}
	if err != nil {
		return err
	}
	h.pending = h.pending[len(batch):]
	return nil
}
