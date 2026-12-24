// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"fmt"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
)

// The alarms of the call detail record service, from the status osbc-cdr publishes (docs/CDR.md). A call is never held up by any of them: they say that records
// are, or may be, missing. A count that rose keeps its alarm as long as those of i3 logging do.
var cdrIDs = []string{"cdr.write.failing", "cdr.records.lost", "cdr.status.unknown"}

// cdrCounts are the signalling service's counts of the records that were not made or not kept (docs/CDR.md, "If a record is lost").
type cdrCounts struct {
	known   bool   // they could be read
	dropped uint64 // over the budget of a second
	unmade  uint64 // a call ended whose data was not on this node
	expired uint64 // not fetched from the queue in time
}

// cdrLoss follows one of the counts: how many records it is for as long as its alarm is up.
type cdrLoss struct {
	i3Rise
	n uint64
}

// note takes the count as it is now, if it is known, and says how many were lost within the hold.
func (l *cdrLoss) note(now time.Time, v uint64, known bool) uint64 {
	was := l.i3Rise
	switch {
	case known && !l.i3Rise.note(now, v), !known && !l.held(now):
		l.n = 0
	case known && was.known && v >= was.seen:
		if !was.held(now) {
			l.n = 0
		}
		l.n += v - was.seen
	case known && was.known: // the process started again and counts from zero
		if !was.held(now) {
			l.n = 0
		}
		l.n += v
	}
	return l.n
}

type cdrRun struct {
	seeded                        bool
	dropped, unmade, expired, bad cdrLoss // cdrCounts, and the entries of the queue that were not records
	earlier                       i3Rise  // a loss an earlier run raised the alarm for
}

// seed gives the alarm that an earlier run of the management service raised its hold again, once.
func (r *cdrRun) seed(now time.Time, active []alarm.Alarm) {
	if r.seeded {
		return
	}
	r.seeded = true
	for _, a := range active {
		if a.ID == "cdr.records.lost" {
			r.earlier.at = now
		}
	}
}

// cdrWait is how long a finished call waits in the queue of the signalling service (cdrPlanFor of internal/render): the operator has that long to act.
const cdrWait = "two minutes (one minute with less than 128 MB of shared memory)"

// conditions are the alarms that hold, and the ones this look decides. c are the signalling service's counts.
func (r *cdrRun) conditions(now time.Time, st cdr.Status, err error, c cdrCounts) ([]alarm.Condition, []string) {
	if err != nil {
		// nothing is known of the rest: what is raised stays
		return []alarm.Condition{{ID: "cdr.status.unknown", Detail: plain(err.Error())}}, []string{"cdr.status.unknown"}
	}
	var out []alarm.Condition
	if st.Failing {
		out = append(out, alarm.Condition{ID: "cdr.write.failing", Detail: "the call detail record store cannot be written (a full or failing disk?): finished calls wait in the signalling service's queue for " + cdrWait + " and are then lost"})
	} else if st.QueueDown {
		out = append(out, alarm.Condition{ID: "cdr.write.failing", Detail: "the call detail record service cannot read the signalling service's queue: finished calls are lost after " + cdrWait})
	}
	// each is noted, whatever the others say
	var why []string
	for _, l := range []struct {
		n    uint64
		what string
	}{
		{r.unmade.note(now, c.unmade, c.known), "of calls that ended with no data of the call on this node (a takeover, when the other node could not tell it, or this node's signalling service was started again)"},
		{r.dropped.note(now, c.dropped, c.known), "over the limit of records in a second (a flood of refused calls, or too little shared memory)"},
		{r.expired.note(now, c.expired, c.known), "that waited in the queue for longer than it keeps them, " + cdrWait + " (the call detail record service did not run or could not write)"},
		{r.bad.note(now, st.Bad, true), "whose entries of the queue were not records"},
	} {
		if l.n > 0 {
			why = append(why, fmt.Sprintf("%d %s", l.n, l.what))
		}
	}
	switch {
	case len(why) > 0:
		out = append(out, alarm.Condition{ID: "cdr.records.lost", Detail: "call detail records were lost: " + strings.Join(why, "; ")})
	case r.earlier.held(now):
		out = append(out, alarm.Condition{ID: "cdr.records.lost", Detail: "call detail records were lost before the management service started: some calls have no record"})
	}
	return out, cdrIDs
}

// cdrConditions are the alarms of the call detail record service for this look: none, and all of them ended, when the running configuration keeps no records.
func (s *Server) cdrConditions() ([]alarm.Condition, []string) {
	if len(s.cdrStoresNow()) == 0 {
		s.cdrAl = cdrRun{}
		return nil, cdrIDs
	}
	st, err := s.deps.CDRStatus()
	s.cdrAl.seed(s.deps.Now(), s.deps.Alarms.Active())
	var c cdrCounts
	if s.deps.Signalling != nil {
		if sig, serr := s.deps.Signalling(); serr == nil && sig.CountersOK {
			n := func(name string) uint64 { return nonNeg(sig.Counters[name]) } // a counter that is not there has not counted yet
			c = cdrCounts{known: true, dropped: n("cdr_dropped"), unmade: n("cdr_unmade"), expired: n("cdr_expired")}
		}
	}
	return s.cdrAl.conditions(s.deps.Now(), st, err, c)
}

func (s *Server) cdrStoresNow() []*cdr.Store {
	if s.deps.CDR == nil {
		return nil
	}
	return s.deps.CDR()
}
