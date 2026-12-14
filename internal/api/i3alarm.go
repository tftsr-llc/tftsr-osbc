// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"fmt"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/i3log/service"
)

// The alarms of i3 logging, from the status osbc-i3log publishes and the signalling service's count of copies it could not send (docs/I3-LOGGING.md).
const (
	i3LostHold = 30 * time.Minute // an event lost, or refused, keeps its alarm this long after the last
	i3Failures = 3                // attempts in a row that failed: the server is unreachable
)

var i3IDs = []string{"i3log.status.unknown", "i3log.server_unreachable", "i3log.events_lost", "i3log.events_refused"}

// i3Rise follows a count that only grows while its process runs: at says when it last rose.
type i3Rise struct {
	known bool // the count has been seen: what it held at the first look did not rise then
	seen  uint64
	at    time.Time
}

// note takes the count as it is now and says whether it rose within the hold. A count that fell is of a process that started again: what it has is new.
func (r *i3Rise) note(now time.Time, v uint64) bool {
	if r.known && (v > r.seen || v < r.seen && v > 0) {
		r.at = now
	}
	r.known, r.seen = true, v
	return r.held(now)
}

func (r *i3Rise) held(now time.Time) bool { return !r.at.IsZero() && now.Sub(r.at) < i3LostHold }

type i3Run struct {
	seeded                            bool
	lost, rejected, dropped, uncopied i3Rise
	earlier                           i3Rise             // a loss an earlier run of the management service raised the alarm for
	refused                           map[string]*i3Rise // by server
}

// seed gives the alarms an earlier run of the management service raised their hold again, once.
func (r *i3Run) seed(now time.Time, active []alarm.Alarm) {
	if r.seeded {
		return
	}
	r.seeded = true
	for _, a := range active {
		switch a.ID {
		case "i3log.events_lost":
			r.earlier.at = now
		case "i3log.events_refused":
			r.server(a.Key).at = now
		}
	}
}

func (r *i3Run) server(name string) *i3Rise {
	if r.refused == nil {
		r.refused = map[string]*i3Rise{}
	}
	if r.refused[name] == nil {
		r.refused[name] = &i3Rise{}
	}
	return r.refused[name]
}

// conditions are the alarms that hold, and the ones this look decides. copiesDropped is the signalling service's count (i3_dropped), negative when it is
// not known.
func (r *i3Run) conditions(now time.Time, st service.Status, err error, copiesDropped int64) ([]alarm.Condition, []string) {
	if err != nil {
		// nothing is known of the rest: what is raised stays
		return []alarm.Condition{{ID: "i3log.status.unknown", Detail: err.Error()}}, []string{"i3log.status.unknown"}
	}
	var out []alarm.Condition
	// each is noted, whatever the others say
	lost := []struct {
		rose bool
		what string
	}{
		{r.lost.note(now, st.Lost), "dropped by the spool"},
		{r.rejected.note(now, st.Rejected), "no event could be made of a copy"},
		{r.dropped.note(now, st.Dropped), "the spool did not take an event"},
		{false, "not copied by the signalling service (i3_dropped: too large, or too many of one call)"},
	}
	if copiesDropped >= 0 {
		lost[3].rose = r.uncopied.note(now, uint64(copiesDropped))
	} else {
		lost[3].rose = r.uncopied.held(now)
	}
	var why []string
	if r.earlier.held(now) {
		why = append(why, "lost before the management service restarted")
	}
	for _, l := range lost {
		if l.rose {
			why = append(why, l.what)
		}
	}
	if len(why) > 0 {
		out = append(out, alarm.Condition{ID: "i3log.events_lost", Detail: "events of calls are missing from the record: " + strings.Join(why, "; ")})
	}
	for _, s := range st.Servers {
		if !s.Up && s.ConsecutiveFailures >= i3Failures {
			out = append(out, alarm.Condition{ID: "i3log.server_unreachable", Key: s.Name,
				Detail: fmt.Sprintf("the last attempts failed (%s): events wait in the spool", s.LastError)})
		}
		if r.server(s.Name).note(now, s.Quarantined+s.QuarantineEvicted+s.QuarantineLost) {
			out = append(out, alarm.Condition{ID: "i3log.events_refused", Key: s.Name, Detail: "the logging service refused events, which are kept apart in the spool's quarantine"})
		}
	}
	return out, i3IDs
}

// i3Conditions are the alarms of i3 logging for this look: none, and all of them ended, when the configuration has no i3 logging.
func (s *Server) i3Conditions() ([]alarm.Condition, []string) {
	st, configured, err := s.deps.I3()
	if !configured {
		s.i3 = i3Run{}
		return nil, i3IDs
	}
	s.i3.seed(s.deps.Now(), s.deps.Alarms.Active())
	dropped := int64(-1)
	if s.deps.Signalling != nil {
		if sig, serr := s.deps.Signalling(); serr == nil && sig.CountersOK {
			dropped = sig.Counters["i3_dropped"]
		}
	}
	return s.i3.conditions(s.deps.Now(), st, err, dropped)
}
