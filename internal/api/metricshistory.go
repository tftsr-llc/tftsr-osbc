// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/metricshist"
)

func (s *Server) historyRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/v1/metrics/history", OperationID: "metrics.history",
			Summary: "The charts of one prebuilt dashboard as numbers over time, from the history this service keeps in memory since it started (query: dashboard, a uid of GET /v1/dashboards; range, 1h or 24h); the same permission as the status. demo_until, when present, says that the history up to that time is generic example data (monitoring.demo_history), not measured",
			Auth:    AuthPermission, Permission: auth.PermStatusRead, Response: metricshist.Result{}, Handler: s.metricsHistory},
	}
}

func (s *Server) metricsHistory(c *Call) (any, error) {
	q := c.R.URL.Query()
	for k, v := range q {
		if (k != "dashboard" && k != "range") || len(v) != 1 {
			return nil, errf(http.StatusBadRequest, "invalid", "the query takes dashboard and range, once each")
		}
	}
	res, err := s.hist.Query(q.Get("dashboard"), q.Get("range"), s.deps.Now())
	if err != nil {
		return nil, errf(http.StatusBadRequest, "invalid", "dashboard is the uid of a dashboard of GET /v1/dashboards, and range is 1h or 24h")
	}
	return res, nil
}

// sampleHistory gives the history what the exporter produces now (the same collection as GET /v1/metrics, not a request to it). Only a metric with no
// label or with one label becomes a series; the histograms are not charted.
func (s *Server) sampleHistory() {
	defer func() { // this runs outside a request: a failure of one collection must not stop the service
		if r := recover(); r != nil && s.deps.Logf != nil {
			s.deps.Logf("metrics history: a sample was skipped: %v", r)
		}
	}()
	now := s.deps.Now()
	if s.deps.DemoHistory != nil && s.deps.DemoHistory() {
		s.hist.SeedDemo(now) // does nothing while it is there
	} else {
		s.hist.DropDemo() // does nothing when there is none
	}
	p := s.collectMetrics(now)
	var obs []metricshist.Obs
	for _, f := range p.fams {
		if f.typ == "histogram" {
			continue
		}
		for _, sm := range f.samples {
			o := metricshist.Obs{Name: f.seriesName(sm), Counter: f.typ == "counter", Value: float64(sm.value), At: f.readAt}
			if sm.isFloat {
				o.Value = sm.fvalue
			}
			switch len(sm.labels) {
			case 0:
			case 2:
				o.Label, o.LabelValue = sm.labels[0], sm.labels[1]
			default:
				continue
			}
			obs = append(obs, o)
		}
	}
	s.hist.Add(now, obs)
}
