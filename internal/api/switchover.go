// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

// SwitchRefused is the answer of the HA service that it will not hand the role over, with its reason (a standby that is not ready, a node that is not active).
type SwitchRefused struct{ Reason string }

func (e *SwitchRefused) Error() string { return "the switchover was refused: " + e.Reason }

// SwitchoverResponse says the request was taken: the hand-over follows within a few heartbeats, and the status of the pair shows it.
type SwitchoverResponse struct {
	State string `json:"state"`
}

func (s *Server) haRoutes() []Route {
	return []Route{
		{Method: http.MethodPost, Path: "/v1/ha/switchover", OperationID: "ha.switchover",
			Summary: "Make the pair switch over: on the active node it hands the role to the standby, on the standby it asks the active node to hand the role to this one (calls and media are not kept yet: see docs/MAINTENANCE.md)",
			Auth:    AuthPermission, Permission: auth.PermMaintenance, Response: SwitchoverResponse{}, Audited: true, Handler: s.haSwitchover},
	}
}

func (s *Server) haSwitchover(c *Call) (any, error) {
	if s.deps.Switchover == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this host is not a node of a pair")
	}
	c.Target("ha")
	if s.deps.Role != nil {
		if role, _, err := s.deps.Role(); err == nil && role != "" {
			c.Note("node_role", role)
			if role == "standby" {
				c.Note("forwarded", "to the active node") // the standby's HA service asks the active node over the link of the pair
			}
		}
	}
	ctx, cancel := context.WithTimeout(c.R.Context(), 20*time.Second)
	defer cancel()
	err := s.deps.Switchover(ctx)
	var refused *SwitchRefused
	switch {
	case err == nil:
		return SwitchoverResponse{State: "asked"}, nil
	case errors.As(err, &refused):
		return nil, errf(http.StatusConflict, "refused", "%s", refused.Reason)
	}
	s.deps.Logf("api: switchover: %v", err) // what the host said stays in the log
	return nil, errf(http.StatusServiceUnavailable, "unavailable", "the HA service did not take the request")
}
