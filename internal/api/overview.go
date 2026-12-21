// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"

	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

// ServiceView is the state of one service as the last published status shows it: up, down, or unknown (no current status).
type ServiceView struct {
	State string `json:"state"`
}

// HAView is the node's place in its pair. Role is "active", "standby", another role the HA service gave, or "unknown" when it cannot be read now.
type HAView struct {
	Configured bool   `json:"configured"`
	Role       string `json:"role,omitempty"`
}

// OverviewResponse is the state of this node at a glance, for the dashboard: what is running, whether it takes calls, how many are up, how full it is, and its
// place in its pair. A value that is not known is left out or says unknown; it is never made up.
type OverviewResponse struct {
	Signalling ServiceView `json:"signalling"`
	MediaRelay ServiceView `json:"media_relay"`
	// Calls is how many calls are up, when the dialogs were listed lately.
	Calls *int `json:"calls,omitempty"`
	// TakingCalls is yes, no, or unknown (the state of the quiesce is not published, or the signalling service is not known to run).
	TakingCalls string `json:"taking_calls"`
	// RefusingCode is the answer new calls get while the node is quiesced; absent when it takes calls (or that is not known).
	RefusingCode  *int          `json:"refusing_code,omitempty"`
	MemoryPercent *int          `json:"memory_percent,omitempty"`
	PortsPercent  *int          `json:"ports_percent,omitempty"`
	HA            HAView        `json:"ha"`
	Alarms        *AlarmSummary `json:"alarms,omitempty"`
}

func (s *Server) overviewRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/v1/overview", OperationID: "overview", Summary: "The state of this node at a glance: services, calls, load, place in the pair, alarms",
			Auth: AuthPermission, Permission: auth.PermStatusRead, Response: OverviewResponse{}, Handler: s.overview},
	}
}

func serviceState(known, present, active bool) string {
	switch {
	case !known:
		return "unknown"
	case !present:
		return "not here"
	case active:
		return "up"
	}
	return "down"
}

func (s *Server) overview(*Call) (any, error) {
	out := OverviewResponse{Signalling: ServiceView{State: "unknown"}, MediaRelay: ServiceView{State: "unknown"}, TakingCalls: "unknown"}
	if s.deps.Signalling != nil {
		if st, err := s.deps.Signalling(); err == nil {
			out.Signalling.State = serviceState(true, st.Kamailio.Present, st.Kamailio.Active)
			out.MediaRelay.State = serviceState(true, st.Relay.Present, st.Relay.Active)
			if st.Dialogs != nil && st.Dialogs.Count >= 0 && s.deps.Now().Sub(st.Dialogs.Time) <= sigstatus.MaxDialogsAge {
				n := st.Dialogs.Count
				out.Calls = &n
			}
			switch {
			case st.Maintenance != nil && *st.Maintenance != 0:
				c := *st.Maintenance
				out.RefusingCode = &c
				out.TakingCalls = "no"
			case st.Maintenance != nil && st.Kamailio.Present && st.Kamailio.Active:
				out.TakingCalls = "yes"
			case st.Maintenance != nil:
				out.TakingCalls = "no"
			}
			if st.Shmem != nil {
				p := st.Shmem.Percent
				out.MemoryPercent = &p
			}
			if st.Ports != nil {
				p := st.Ports.Percent
				out.PortsPercent = &p
			}
		}
	}
	if s.deps.Role != nil {
		role, configured, err := s.deps.Role()
		out.HA.Configured = configured
		if configured {
			out.HA.Role = "unknown"
			if err == nil && role != "" {
				out.HA.Role = role
			}
		}
	}
	if s.deps.Alarms != nil {
		out.Alarms = summarize(s.deps.Alarms.Active())
	}
	return out, nil
}
