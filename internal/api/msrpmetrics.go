// SPDX-License-Identifier: AGPL-3.0-only

package api

import "regexp"

// a label is a name a TLS context could have
var msrpListName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// the most lists a configuration could have
const msrpMaxLists = 64

// msrpMetrics adds the metrics of the MSRP relay from its status, only on a host configured for it.
func (s *Server) msrpMetrics(p *prom) {
	if s.deps.MSRP == nil {
		return
	}
	st, configured, err := s.deps.MSRP()
	if !configured {
		return
	}
	p.family("osbc_msrp_up", "gauge", "1 while the status of the MSRP relay is current.")
	p.sample("osbc_msrp_up", b2i(err == nil))
	if err != nil {
		return
	}
	one := func(name, typ, help string, v int64) {
		p.family(name, typ, help)
		p.sample(name, v)
	}
	one("osbc_msrp_sessions", "gauge", "Text sessions open.", int64(st.Stats.Sessions))
	one("osbc_msrp_sessions_limit", "gauge", "The most sessions the relay holds.", int64(st.MaxSessions))
	one("osbc_msrp_sessions_opened_total", "counter", "Sessions opened; the relay's counters restart from zero with it.", u2i(st.Stats.Opened))
	one("osbc_msrp_messages_forwarded_total", "counter", "Requests passed from one side to the other.", u2i(st.Stats.Forwarded))
	one("osbc_msrp_timed_out_total", "counter", "Requests nobody answered in time.", u2i(st.Stats.TimedOut))
	one("osbc_msrp_dial_failed_total", "counter", "Connections the relay could not make to a peer.", u2i(st.Stats.DialFailed))
	p.family("osbc_msrp_refused_total", "counter", "Connections, requests and sessions refused, by reason.")
	for _, r := range []struct {
		reason string
		v      uint64
	}{{"source", st.Stats.RefusedSource}, {"unknown", st.Stats.RefusedUnknown}, {"policy", st.Stats.RefusedPolicy}, {"rate", st.Stats.RefusedRate}, {"tls", st.Stats.RefusedTLS}, {"full", st.Stats.RefusedFull}} {
		p.sample("osbc_msrp_refused_total", u2i(r.v), "reason", r.reason)
	}
	p.family("osbc_msrp_revocation_list_loaded", "gauge", "1 while the relay holds the revocation list of the TLS context.")
	seen := map[string]bool{}
	for _, l := range st.Lists {
		if len(seen) < msrpMaxLists && msrpListName.MatchString(l.Context) && !seen[l.Context] {
			seen[l.Context] = true
			p.sample("osbc_msrp_revocation_list_loaded", b2i(l.Loaded), "context", l.Context)
		}
	}
}
