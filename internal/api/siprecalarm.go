// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"strconv"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
)

// The alarms of the recording client, from the status osbc-siprec publishes (docs/SIPREC.md). A count that rose keeps its alarm as long as those of i3 logging do.
var siprecIDs = []string{"siprec.status.unknown", "siprec.unrecorded", "siprec.no_server", "siprec.calls.not_recorded", "siprec.ports.unknown"}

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
		out = append(out, alarm.Condition{ID: "siprec.unrecorded", Detail: "an emergency call went on with no recording because no recording server answered, the media relay gave no copy, there were no media ports for one, or its recording lost its audio (fail open): that call has no recording, or one with a gap"})
	}
	if r.refused.note(now, nonNeg(st.Stats.Refused)) || r.refusedBefore.held(now) {
		out = append(out, alarm.Condition{ID: "siprec.no_server", Detail: "a recording was asked for and no recording server answered, the media relay gave no copy, the limit of recordings was reached, or a recording lost its audio: the call is not recorded, or with a gap"})
	}
	if st.Stats.NotRecorded > 0 || st.Stats.Unheard > 0 {
		out = append(out, alarm.Condition{ID: "siprec.calls.not_recorded", Detail: notRecordedDetail(st.Stats)})
	}
	if st.Stats.PortsUnknown {
		out = append(out, alarm.Condition{ID: "siprec.ports.unknown", Detail: "the recording client cannot count the media ports in use: calls are recorded, and it does not see when few ports are left for calls (it still takes at most half)"})
	}
	return out, siprecIDs
}

// about writes a number exactly up to 20 and rounded down above: every new wording of an alarm is written to disk.
func about(n int) string {
	if n <= 20 {
		return strconv.Itoa(n)
	}
	return "more than " + strconv.Itoa((n-1)/10*10)
}

func notRecordedDetail(st siprec.Stats) string {
	switch {
	case st.Unheard == 0:
		return missingDetail(st)
	case st.NotRecorded == 0:
		return unheardDetail(st)
	}
	return missingDetail(st) + "; " + unheardDetail(st)
}

// unheardDetail is about the recordings of calls that use a codec no recording server took.
func unheardDetail(st siprec.Stats) string {
	of := ""
	if st.Unheard == 1 {
		if st.UnheardEmergency == 1 {
			of = " (an emergency call)"
		}
		return "1 call that is recorded" + of + " uses a codec that the recording server did not take: its recording may have no sound"
	}
	switch n := st.UnheardEmergency; {
	case n == 1:
		of = " (1 is an emergency call)"
	case n > 1:
		of = " (" + about(n) + " are emergency calls)"
	}
	return about(st.Unheard) + " calls that are recorded" + of + " use a codec that the recording server did not take: their recordings may have no sound"
}

func missingDetail(st siprec.Stats) string {
	s := about(st.NotRecorded) + " calls that are to be recorded are up and are not recorded"
	if st.NotRecorded == 1 {
		s = "1 call that is to be recorded is up and is not recorded"
	}
	switch n := st.NotRecordedEmergency; {
	case n == 1:
		s += " (1 is an emergency call)"
	case n > 1:
		s += " (" + about(n) + " are emergency calls)"
	}
	if st.PortsFull {
		return s + ": recording holds as many media ports as it may, or too few are free (they are kept for calls)"
	}
	return s + ": every try so far failed, or the recording lost its audio"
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
