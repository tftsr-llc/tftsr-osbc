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
			Summary: "Ask the active node of the pair to hand the role to its standby (calls and media are not kept yet: see docs/MAINTENANCE.md)",
			Auth:    AuthPermission, Permission: auth.PermMaintenance, Response: SwitchoverResponse{}, Audited: true, Handler: s.haSwitchover},
	}
}

func (s *Server) haSwitchover(c *Call) (any, error) {
	if s.deps.Switchover == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this host is not a node of a pair")
	}
	c.Target("ha")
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
