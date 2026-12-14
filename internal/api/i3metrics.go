// SPDX-License-Identifier: AGPL-3.0-only

package api

import "github.com/tftsr-llc/tftsr-osbc/internal/config"

// i3Metrics adds the metrics of the i3 logging service from its status, only on a host configured for it. A status that cannot be read says nothing but
// that the service is not up. The labels are the configured names of the Logging Services and a fixed list of reasons: nothing of a call is a label.
func (s *Server) i3Metrics(p *prom) {
	if s.deps.I3 == nil {
		return
	}
	st, configured, err := s.deps.I3()
	if !configured {
		return
	}
	p.family("osbc_i3log_up", "gauge", "1 while the status of the i3 logging service is current.")
	p.sample("osbc_i3log_up", b2i(err == nil))
	if err != nil {
		return
	}
	p.family("osbc_i3log_copies_received_total", "counter", "Copies of SIP messages the i3 logging service received; its counters restart from zero with it.")
	p.sample("osbc_i3log_copies_received_total", u2i(st.Received))
	p.family("osbc_i3log_events_submitted_total", "counter", "Events the service gave its spool.")
	p.sample("osbc_i3log_events_submitted_total", u2i(st.Submitted))
	p.family("osbc_i3log_copies_discarded_total", "counter", "Copies and events that did not reach the spool, by reason.")
	p.sample("osbc_i3log_copies_discarded_total", u2i(st.NotMarked), "reason", "not_marked")
	p.sample("osbc_i3log_copies_discarded_total", u2i(st.Malformed), "reason", "malformed")
	p.sample("osbc_i3log_copies_discarded_total", u2i(st.Rejected), "reason", "rejected")
	p.sample("osbc_i3log_copies_discarded_total", u2i(st.Dropped), "reason", "dropped")
	p.family("osbc_i3log_events_lost_total", "counter", "Events the spool dropped.")
	p.sample("osbc_i3log_events_lost_total", u2i(st.Lost))
	p.family("osbc_i3log_spool_bytes", "gauge", "The size of the events waiting in the spool.")
	p.sample("osbc_i3log_spool_bytes", st.SpoolBytes)
	p.family("osbc_i3log_spool_budget_bytes", "gauge", "The size the spool may reach.")
	p.sample("osbc_i3log_spool_budget_bytes", st.SpoolBudget)

	// the file is another service's: it names no more series than a configuration could
	var listed []int
	seen := map[string]bool{}
	for i, v := range st.Servers {
		if len(listed) < config.MaxI3LogServers && config.ValidI3ServerName(v.Name) && !seen[v.Name] {
			listed, seen[v.Name] = append(listed, i), true
		}
	}
	perServer := func(name, typ, help string, value func(i int) int64) {
		p.family(name, typ, help)
		for _, i := range listed {
			p.sample(name, value(i), "server", st.Servers[i].Name)
		}
	}
	perServer("osbc_i3log_server_up", "gauge", "1 unless the last attempt to reach the Logging Service failed.", func(i int) int64 { return b2i(st.Servers[i].Up) })
	perServer("osbc_i3log_server_queue_events", "gauge", "Events waiting for the Logging Service.", func(i int) int64 { return int64(st.Servers[i].QueueDepth) })
	perServer("osbc_i3log_server_queue_bytes", "gauge", "The size of the events waiting for the Logging Service.", func(i int) int64 { return st.Servers[i].QueueBytes })
	perServer("osbc_i3log_server_oldest_event_seconds", "gauge", "The age of the oldest event waiting for the Logging Service.", func(i int) int64 { return int64(st.Servers[i].OldestAge.Seconds()) })
	perServer("osbc_i3log_server_delivered_total", "counter", "Events the Logging Service took.", func(i int) int64 { return u2i(st.Servers[i].Delivered) })
	perServer("osbc_i3log_server_retries_total", "counter", "Attempts to deliver that failed and were tried again.", func(i int) int64 { return u2i(st.Servers[i].Retries) })
	perServer("osbc_i3log_server_refused_total", "counter", "Events the Logging Service refused, kept in quarantine or lost from it.", func(i int) int64 {
		v := st.Servers[i]
		return u2i(v.Quarantined + v.QuarantineLost) // an evicted one was counted when it was put there
	})
}
