// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
)

// The alarms of the call detail record service, from the status osbc-cdr publishes (docs/CDR.md). A call is never held up by any of them: they say that records
// are, or may be, missing. A count that rose keeps its alarm as long as those of i3 logging do.
var cdrIDs = []string{"cdr.write.failing", "cdr.records.lost", "cdr.status.unknown"}

type cdrRun struct {
	seeded                bool
	dropped, bad, earlier i3Rise // records the script dropped (a flood), entries of the queue that were not records, and a loss an earlier run raised the alarm for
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

// conditions are the alarms that hold, and the ones this look decides. dropped is the signalling service's count (cdr_dropped), negative when it is not known.
func (r *cdrRun) conditions(now time.Time, st cdr.Status, err error, dropped int64) ([]alarm.Condition, []string) {
	if err != nil {
		// nothing is known of the rest: what is raised stays
		return []alarm.Condition{{ID: "cdr.status.unknown", Detail: plain(err.Error())}}, []string{"cdr.status.unknown"}
	}
	var out []alarm.Condition
	if st.Failing {
		out = append(out, alarm.Condition{ID: "cdr.write.failing", Detail: "the call detail record store cannot be written (a full or failing disk?): finished calls wait in the signalling service's queue for two minutes and are then lost"})
	} else if st.QueueDown {
		out = append(out, alarm.Condition{ID: "cdr.write.failing", Detail: "the call detail record service cannot read the signalling service's queue: finished calls are lost after two minutes"})
	}
	// each is noted, whatever the others say
	lost := r.bad.note(now, st.Bad)
	if dropped >= 0 {
		lost = r.dropped.note(now, nonNeg(dropped)) || lost
	}
	if lost || r.earlier.held(now) {
		out = append(out, alarm.Condition{ID: "cdr.records.lost", Detail: "call detail records were dropped (a flood of refused calls over the limit, or entries of the queue that were not records): some calls have no record"})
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
	dropped := int64(-1)
	if s.deps.Signalling != nil {
		if sig, serr := s.deps.Signalling(); serr == nil && sig.CountersOK {
			if v, ok := sig.Counters["cdr_dropped"]; ok {
				dropped = v
			} else {
				dropped = 0
			}
		}
	}
	return s.cdrAl.conditions(s.deps.Now(), st, err, dropped)
}

func (s *Server) cdrStoresNow() []*cdr.Store {
	if s.deps.CDR == nil {
		return nil
	}
	return s.deps.CDR()
}
