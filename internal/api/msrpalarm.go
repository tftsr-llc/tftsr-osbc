// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"fmt"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/crl"
	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
)

// The alarms of the MSRP relay, from the status osbc-msrp publishes (docs/MSRP.md). A count that rose keeps its alarm as long as those of i3 logging do.
var msrpIDs = []string{"msrp.status.unknown", "msrp.sessions.refused", "msrp.sessions.high", "msrp.connect.failed", "msrp.tls.refused", "msrp.revocation.unchecked"}

type msrpRun struct {
	seeded                               bool
	full, dial, refTLS                   i3Rise
	fullBefore, dialBefore, refTLSBefore i3Rise // raised by an earlier run of the management service
	high                                 bool   // the sessions alarm is up: it ends only below the margin
}

// seed gives the alarms of counts that an earlier run of the management service raised their hold again, once.
func (r *msrpRun) seed(now time.Time, active []alarm.Alarm) {
	if r.seeded {
		return
	}
	r.seeded = true
	for _, a := range active {
		switch a.ID {
		case "msrp.sessions.high":
			r.high = true
		case "msrp.sessions.refused":
			r.fullBefore.at = now
		case "msrp.connect.failed":
			r.dialBefore.at = now
		case "msrp.tls.refused":
			r.refTLSBefore.at = now
		}
	}
}

// conditions are the alarms that hold, and the ones this look decides. installed is what the installer of the revocation lists says is kept.
func (r *msrpRun) conditions(now time.Time, st msrp.Status, err error, installed []crl.Entry) ([]alarm.Condition, []string) {
	if err != nil {
		// nothing is known of the rest: what is raised stays
		return []alarm.Condition{{ID: "msrp.status.unknown", Detail: err.Error()}}, []string{"msrp.status.unknown"}
	}
	var out []alarm.Condition
	raise := func(id, key, detail string) { out = append(out, alarm.Condition{ID: id, Key: key, Detail: detail}) }
	// each count is noted, whatever an earlier run said
	if r.full.note(now, st.Stats.RefusedFull) || r.fullBefore.held(now) {
		raise("msrp.sessions.refused", "", "a text session was refused because the relay holds as many as it may (msrp.max_sessions)")
	}
	// up at 90% or more, down below 80%: a count that moves about the edge sends one alarm, not one at every look
	used, limit := st.Stats.Sessions, st.MaxSessions
	r.high = limit > 0 && (used*10 >= limit*9 || r.high && used*10 >= limit*8)
	if r.high {
		raise("msrp.sessions.high", "", fmt.Sprintf("%d of %d sessions are open: at the limit new ones are refused", st.Stats.Sessions, st.MaxSessions))
	}
	if r.dial.note(now, st.Stats.DialFailed) || r.dialBefore.held(now) {
		raise("msrp.connect.failed", "", "the relay could not connect to a peer that waits for it: that session carries no text (the address, the port or its certificate)")
	}
	if r.refTLS.note(now, st.Stats.RefusedTLS) || r.refTLSBefore.held(now) {
		raise("msrp.tls.refused", "", "a secure connection was refused: its certificate did not verify for its leg (authority, address, dates or revocation)")
	}
	good := map[string]bool{}
	for _, e := range installed {
		good[e.Context] = e.State == crl.Valid || e.State == crl.Stale
	}
	for _, l := range st.Lists {
		switch {
		case l.Loaded && l.Error != "":
			raise("msrp.revocation.unchecked", l.Context, fmt.Sprintf("TLS context %s: the relay cannot read the new revocation list (%s): the list it read before stays in force until it ends", l.Context, plain(l.Error)))
		case !l.Loaded && (l.Error != "" || good[l.Context] || !l.NextUpdate.IsZero()):
			raise("msrp.revocation.unchecked", l.Context, fmt.Sprintf("TLS context %s: the relay holds no revocation list, so certificates are not checked for revocation", l.Context))
		}
	}
	return out, msrpIDs
}

// msrpConditions are the alarms of the MSRP relay for this look: none, and all of them ended, when the configuration has no msrp section.
func (s *Server) msrpConditions() ([]alarm.Condition, []string) {
	st, configured, err := s.deps.MSRP()
	if !configured {
		s.msrpAl = msrpRun{}
		return nil, msrpIDs
	}
	s.msrpAl.seed(s.deps.Now(), s.deps.Alarms.Active())
	var installed []crl.Entry
	if s.deps.CRLInstall != nil {
		if in, ierr := s.deps.CRLInstall(); ierr == nil {
			installed = in.Entries
		}
	}
	return s.msrpAl.conditions(s.deps.Now(), st, err, installed)
}
