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

// The standby has records that only it has: of the calls that ended on it while it was active and were not told any more, and of calls it ended itself after that. The active node,
// which is the one that asks, fetches them (docs/HA-REPLICATION.md, "Call records"): "cdrown" gives the marks of the standby's own records, a part with each request, the newest first; the active node
// looks which of them its copy lacks, and "cdrgive" gives those. Both go only in the sealed class.

// cdrPull is where the look at the standby's own records is.
type cdrPull struct {
	walking bool
	recheck bool       // only the newest marks, unless the copy lacks most of them
	want    []cdr.Mark // the copy lacks them, newest first
	last    bool       // nothing more after what is wanted
	again   time.Time
	next    time.Time
	failed  bool
}

// pullHistory fetches what only the standby has, a part with every step. When all has been looked at, the newest are looked at again every ReofferEvery.
func (s *Sender) pullHistory(ctx context.Context) {
	if s.CDRLack == nil || s.CDRAdopt == nil {
		return
	}
	p := &s.pull
	start := s.Now()
	if start.Before(p.next) || !p.walking && start.Before(p.again) {
		return
	}
	for range cdrHistoryRequests {
		if s.Now().Sub(start) >= cdrHistoryTime || !s.isActive() {
			return
		}
		more, err := s.pullStep(ctx, start)
		if refusedAs(err, "the request is not a replication request", "the request is of a kind this node does not know") {
			*p = cdrPull{again: start.Add(ReofferEvery)} // a standby of the release before: asked again, all of it, when it may have been upgraded
			return
		}
		if err != nil {
			p.next = start.Add(authRetry)
			if !p.failed {
				s.Logf("replica: the records that only the standby has could not be fetched: %s", clean(err.Error()))
			}
			p.failed = true
			return
		}
		p.failed = false
		if !more {
			return
		}
	}
}

// pullStep makes one request, and says whether there is more to do now.
func (s *Sender) pullStep(ctx context.Context, now time.Time) (bool, error) {
	p := &s.pull
	if len(p.want) > 0 {
		return true, s.pullWanted(ctx)
	}
	if p.walking && p.last {
		*p = cdrPull{recheck: true, again: now.Add(ReofferEvery)}
		return false, nil
	}
	res, err := s.callSealed(ctx, map[string]any{"op": "cdrown", "start": !p.walking})
	if err != nil {
		return false, err
	}
	var a struct {
		Marks []byte `json:"marks"`
	}
	if err := json.Unmarshal(res, &a); err != nil {
		return false, errors.New("the answer of the standby is not one")
	}
	marks, err := cdr.ParseMarks(a.Marks)
	if err != nil {
		return false, err
	}
	p.walking = true
	if len(marks) == 0 {
		p.last = true
		return true, nil
	}
	lack, err := s.CDRLack(marks)
	if err != nil {
		return false, err
	}
	for i, l := range lack {
		if l {
			p.want = append(p.want, marks[i])
		}
	}
	if p.recheck {
		p.last = 2*len(p.want) <= len(marks)
		p.recheck = p.last
	}
	return true, nil
}

// pullWanted fetches one batch of what the copy lacks. What the standby does not give (the retention removed it) is not asked for again.
func (s *Sender) pullWanted(ctx context.Context) error {
	p := &s.pull
	ask := p.want[:min(len(p.want), cdr.MaxBatchRecords)]
	res, err := s.callSealed(ctx, map[string]any{"op": "cdrgive", "marks": cdr.MarkBytes(ask)})
	var re *ha.SyncRefused
	if errors.As(err, &re) && strings.HasPrefix(re.Reason, PeerPrefix+"cdr: ") {
		s.Logf("replica: the standby did not give %d of its records of calls: %s", len(ask), clean(re.Reason))
		p.want = p.want[len(ask):] // they must not hold the rest back for ever
		return nil
	}
	if err != nil {
		return err
	}
	var a struct {
		CDR []cdr.Record `json:"cdr"`
	}
	if err := json.Unmarshal(res, &a); err != nil || len(a.CDR) > len(ask) {
		return errors.New("the answer of the standby is not one")
	}
	done := len(ask)
	if n := len(a.CDR); n > 0 { // in the order asked, cut to what a frame holds: what comes after the last one is asked for again
		for i, m := range ask {
			if m.ID == a.CDR[n-1].ID {
				done = i + 1
			}
		}
		if !s.isActive() {
			return nil
		}
		if err := s.CDRAdopt(a.CDR); err != nil {
			return err
		}
	}
	p.want = p.want[done:]
	return nil
}
