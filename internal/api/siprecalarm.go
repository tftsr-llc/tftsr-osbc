// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
)

// The alarms of the recording client, from the status osbc-siprec publishes (docs/SIPREC.md). A count that rose keeps its alarm as long as those of i3 logging do.
var siprecIDs = []string{"siprec.status.unknown", "siprec.unrecorded", "siprec.no_server"}

type siprecRun struct {
	seeded                          bool
	unrecorded, refused             i3Rise
	unrecordedBefore, refusedBefore i3Rise // raised by an earlier run of the management service
}

// seed gives the alarms that an earlier run of the management service raised their hold again, once.
func (r *siprecRun) seed(now time.Time, active []alarm.Alarm) {
	if r.seeded {
		return
	}
	r.seeded = true
	for _, a := range active {
		switch a.ID {
		case "siprec.unrecorded":
			r.unrecordedBefore.at = now
		case "siprec.no_server":
			r.refusedBefore.at = now
		}
	}
}

func nonNeg(v int64) uint64 {
	if v < 0 {
		return 0
	}
	return uint64(v)
}

// conditions are the alarms that hold, and the ones this look decides.
func (r *siprecRun) conditions(now time.Time, st siprec.ServiceStatus, err error) ([]alarm.Condition, []string) {
	if err != nil {
		// nothing is known of the rest: what is raised stays
		return []alarm.Condition{{ID: "siprec.status.unknown", Detail: plain(err.Error())}}, []string{"siprec.status.unknown"}
	}
	var out []alarm.Condition
	if r.unrecorded.note(now, nonNeg(st.Stats.Unrecorded)) || r.unrecordedBefore.held(now) {
		out = append(out, alarm.Condition{ID: "siprec.unrecorded", Detail: "an emergency call went on with no recording because no recording server answered (fail open): that call has no recording"})
	}
	if r.refused.note(now, nonNeg(st.Stats.Refused)) || r.refusedBefore.held(now) {
		out = append(out, alarm.Condition{ID: "siprec.no_server", Detail: "a recording was asked for and no recording server answered, or the limit of recordings was reached: the call is not recorded"})
	}
	return out, siprecIDs
}

// siprecConditions are the alarms of the recording client for this look: none, and all of them ended, when the configuration has no siprec section.
func (s *Server) siprecConditions() ([]alarm.Condition, []string) {
	st, configured, err := s.deps.SIPREC()
	if !configured {
		s.siprecAl = siprecRun{}
		return nil, siprecIDs
	}
	s.siprecAl.seed(s.deps.Now(), s.deps.Alarms.Active())
	return s.siprecAl.conditions(s.deps.Now(), st, err)
}
